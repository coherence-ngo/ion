import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  acquireDataRootLock,
  bindStableLocalTrustAnchor,
  buildInputReceipt,
  createBackup,
  evaluateMaintenanceEvidence,
  evaluateTlsEvidence,
  handoverCheck,
  handoverCheckSyntheticForTest,
  initState,
  main,
  readStateBoundSingleLinkFile,
  requireInactiveComposeStatuses,
  restoreBackup,
  resolveHandoverPaths,
  resolveMaintenancePaths,
  validateTlsBindSources,
  validateTlsNetworkBoundary,
  validateTlsRuntimeTopology,
  verifyBackup,
  withOrderedDataRootLocks,
} from "../operator.mjs";
import {
  POLICY_DOMAIN,
  partitionId,
  verifyPolicy,
} from "../../../tools/ion-provider-namespace-boundary/index.mjs";
import {
  signDocument,
  signingKeyFromSeed,
} from "../../../tools/ion-transparency/index.mjs";

async function initializedState(
  path,
  providerSecretSource = null,
  confirmProviderId = null,
  operatorLabel = "Focused local provider test",
) {
  return initState({
    state: path,
    tlsMode: "local",
    operatorLabel,
    certificateOwnerLabel: "Synthetic certificate custodian",
    certificateExpiryResponsibilityLabel: "Synthetic certificate expiry responder",
    hostname: null,
    acmeEmail: null,
    providerSecretSource,
    confirmProviderId,
  });
}

async function settleWithin(promise, timeoutMs) {
  const timedOut = Symbol("timed-out");
  let timeout;
  try {
    return await Promise.race([
      promise,
      new Promise((resolve) => {
        timeout = setTimeout(() => resolve(timedOut), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timeout);
  }
}

async function terminateSpawnedChild(child, exited, label) {
  if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
  const termination = await settleWithin(exited, 5_000);
  if (typeof termination !== "symbol") return termination;

  if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  const forcedTermination = await settleWithin(exited, 5_000);
  assert.notEqual(
    typeof forcedTermination,
    "symbol",
    `${label} ignored both SIGTERM and SIGKILL`,
  );
  throw new Error(`${label} did not exit within 5 seconds after SIGTERM`);
}

async function restartRestoredRustProvider(state) {
  const manifestPath = fileURLToPath(new URL(
    "../../../services/reference-host/Cargo.toml",
    import.meta.url,
  ));
  const buildEnvironment = { ...process.env };
  delete buildEnvironment.CARGO_BUILD_TARGET;
  delete buildEnvironment.CARGO_TARGET_DIR;
  const build = spawnSync("cargo", [
    "build",
    "--locked",
    "--manifest-path",
    manifestPath,
    "--bin",
    "ion-reference-host",
    "--message-format=json-render-diagnostics",
  ], {
    encoding: "utf8",
    timeout: 300_000,
    maxBuffer: 16 * 1024 * 1024,
    env: buildEnvironment,
  });
  assert.equal(
    build.status,
    0,
    `reference host build failed: ${build.stderr || build.error?.message || "unknown failure"}`,
  );
  const binaryArtifacts = build.stdout
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line))
    .filter((message) => message.reason === "compiler-artifact"
      && message.target?.name === "ion-reference-host"
      && message.target?.kind?.includes("bin")
      && typeof message.executable === "string")
    .map((message) => message.executable);
  assert.equal(binaryArtifacts.length, 1, "Cargo did not report exactly one reference-host binary");
  const [binaryPath] = binaryArtifacts;
  assert.equal((await fs.stat(binaryPath)).isFile(), true, "Cargo-reported binary is not a file");

  const environment = {
    ...process.env,
    ION_REFERENCE_DATA: join(state, "provider"),
    ION_REFERENCE_DATA_LOCK_FILE: join(state, "provider-restart.lock"),
    ION_REFERENCE_DEPLOYMENT_MODE: "development",
    ION_REFERENCE_LIFECYCLE_SCHEDULER: "disabled",
    ION_REFERENCE_LISTEN: "127.0.0.1:0",
    ION_REFERENCE_NAMESPACE_ALLOCATION: "required",
    ION_REFERENCE_OPERATOR_LABEL: "Synthetic restored provider restart",
    ION_REFERENCE_PREVIEW_ADMISSION: "open",
    ION_REFERENCE_PROVIDER_SECRET_FILE: join(state, "secrets/provider.seed"),
  };
  delete environment.ION_REFERENCE_LIFECYCLE_OBSERVED_AT_MS;
  delete environment.ION_REFERENCE_PROVIDER_SECRET_HEX;

  const child = spawn(binaryPath, [], {
    env: environment,
    stdio: ["ignore", "ignore", "pipe"],
  });
  const exited = new Promise((accept) => {
    child.once("exit", (code, signal) => accept({ code, signal, error: null }));
    child.once("error", (error) => accept({ code: null, signal: null, error }));
  });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  let termination;
  try {
    await new Promise((accept, reject) => {
      const timeout = setTimeout(() => reject(new Error(
        `restored provider did not reach its listening boundary: ${stderr}`,
      )), 20_000);
      const inspect = () => {
        if (!stderr.includes("ion reference host (provisional) listening on 127.0.0.1:0")) return;
        clearTimeout(timeout);
        child.stderr.off("data", inspect);
        accept();
      };
      child.stderr.on("data", inspect);
      child.once("exit", (code, signal) => {
        clearTimeout(timeout);
        reject(new Error(
          `restored provider exited before listening (code=${code}, signal=${signal}): ${stderr}`,
        ));
      });
      child.once("error", (error) => {
        clearTimeout(timeout);
        reject(new Error(`restored provider launch failed: ${error.message}`));
      });
      inspect();
    });
  } finally {
    termination = await terminateSpawnedChild(
      child,
      exited,
      "restored Rust provider",
    );
  }
  assert.equal(termination.error, null, "restored provider process emitted an error");
  if (process.platform !== "win32") {
    assert.equal(termination.code, 0, "restored provider did not exit cleanly");
    assert.equal(termination.signal, null, "restored provider exited by signal");
    assert.match(stderr, /ion reference host stopping/u);
  }
}

async function freeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      assert.notEqual(address, null);
      assert.equal(typeof address, "object");
      server.close((error) => {
        if (error) reject(error);
        else resolve(address.port);
      });
    });
  });
}

async function restartRestoredNodeProvider(state) {
  const serviceRoot = fileURLToPath(new URL(
    "../../../services/reference-host-node/",
    import.meta.url,
  ));
  const build = spawnSync(
    process.execPath,
    [join(serviceRoot, "scripts/build-wasm.mjs")],
    {
      cwd: serviceRoot,
      encoding: "utf8",
      timeout: 300_000,
      maxBuffer: 16 * 1024 * 1024,
      env: { ...process.env },
    },
  );
  assert.equal(
    build.status,
    0,
    `Node WASM build failed: ${build.stderr || build.error?.message || "unknown failure"}`,
  );

  for (let attempt = 1; attempt <= 3; attempt += 1) {
    const port = await freeLoopbackPort();
    const listen = `127.0.0.1:${port}`;
    const environment = {
      ...process.env,
      ION_NODE_REFERENCE_DATA: join(state, "provider"),
      ION_NODE_REFERENCE_LISTEN: listen,
      ION_NODE_PUBLIC_ENDPOINT: `http://${listen}`,
      ION_NODE_WASM_BINDING: join(serviceRoot, "runtime/ion-wasm/ion_wasm.js"),
      ION_NODE_NAMESPACE_ALLOCATION: "required",
      ION_NODE_OPERATOR_LABEL: "Synthetic restored Node provider restart",
      ION_NODE_PREVIEW_ADMISSION: "open",
      ION_NODE_PROVIDER_SECRET_HEX:
        (await fs.readFile(join(state, "secrets/provider.seed"))).toString("hex"),
      ION_NODE_LIFECYCLE_SCHEDULER: "disabled",
    };
    delete environment.ION_NODE_LIFECYCLE_OBSERVED_AT_MS;

    const child = spawn(process.execPath, [join(serviceRoot, "src/main.ts")], {
      cwd: serviceRoot,
      env: environment,
      stdio: ["ignore", "ignore", "pipe"],
    });
    const exited = new Promise((accept) => {
      child.once("exit", (code, signal) => accept({ code, signal, error: null }));
      child.once("error", (error) => accept({ code: null, signal: null, error }));
    });
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => { stderr += chunk; });

    let startupError = null;
    try {
      await new Promise((accept, reject) => {
        const expected = `ion Node reference host (provisional) listening on ${listen}`;
        const timeout = setTimeout(
          () => reject(new Error(`restored Node provider did not listen: ${stderr}`)),
          20_000,
        );
        const inspect = () => {
          if (!stderr.includes(expected)) return;
          clearTimeout(timeout);
          child.stderr.off("data", inspect);
          accept();
        };
        child.stderr.on("data", inspect);
        child.once("exit", (code, signal) => {
          clearTimeout(timeout);
          reject(new Error(
            `restored Node provider exited before listening (code=${code}, signal=${signal}): ${stderr}`,
          ));
        });
        child.once("error", (error) => {
          clearTimeout(timeout);
          reject(new Error(`restored Node provider launch failed: ${error.message}`));
        });
        inspect();
      });
    } catch (error) {
      startupError = error;
    }

    const termination = await terminateSpawnedChild(
      child,
      exited,
      "restored Node provider",
    );
    if (startupError !== null) {
      if (attempt < 3 && /EADDRINUSE/u.test(stderr)) continue;
      throw startupError;
    }

    assert.equal(termination.error, null, "restored Node provider emitted an error");
    if (process.platform !== "win32") {
      assert.equal(termination.code, 0, "restored Node provider did not exit cleanly");
      assert.equal(termination.signal, null, "restored Node provider exited by signal");
      assert.match(stderr, /ion Node reference host stopped cleanly/u);
    }
    return;
  }

  assert.fail("restored Node provider exhausted loopback port retries");
}

function handoverFieldSha256(field, value) {
  return createHash("sha256")
    .update(`ion:community-provider-handover:${field}:v0\0`)
    .update(Buffer.from(value, "utf8"))
    .digest("hex");
}

test("the stock Caddy file capability has one bounded non-root execution allowance", async () => {
  const compose = await fs.readFile(new URL("../compose.yaml", import.meta.url), "utf8");
  const operator = await fs.readFile(new URL("../operator.mjs", import.meta.url), "utf8");
  const providerBlock = compose.slice(
    compose.indexOf("  provider:\n"),
    compose.indexOf("  tls-proxy:\n"),
  );
  const proxyBlock = compose.slice(
    compose.indexOf("  tls-proxy:\n"),
    compose.indexOf("\nnetworks:\n"),
  );
  assert.doesNotMatch(providerBlock, /cap_add:/u);
  assert.match(proxyBlock, /cap_drop:\n\s+- ALL\n/u);
  assert.match(proxyBlock, /cap_add:\n\s+- NET_BIND_SERVICE\n/u);
  assert.match(proxyBlock, /security_opt:\n\s+- no-new-privileges:true\n/u);
  assert.match(operator, /http_port 8080/u);
  assert.match(operator, /https_port 8443/u);
  assert.match(
    operator,
    /"up", "--detach", "--build", "--force-recreate", "--wait", "--wait-timeout", "180"/u,
  );
  const upSource = operator.slice(operator.indexOf("async function up(state)"));
  const bindPreflightIndex = upSource.indexOf("await validateTlsBindSources(state);");
  const composeConfigIndex = upSource.indexOf('runCompose(state, ["config", "--quiet"]');
  assert.ok(bindPreflightIndex >= 0);
  assert.ok(composeConfigIndex >= 0);
  assert.ok(bindPreflightIndex < composeConfigIndex);
  assert.match(operator, /certificate\.raw\.byteLength > MAX_TLS_LEAF_DER_BYTES/u);
  assert.match(
    operator,
    /socket\.once\("error", \(\) => finish\(new Error\("TLS observation failed"\)\)\)/u,
  );
  assert.doesNotMatch(operator, /TLS observation failed: \$\{error\.message\}/u);
});

test("the documented local loopback bind inventory matches the implemented boundary", async () => {
  const operator = await fs.readFile(new URL("../operator.mjs", import.meta.url), "utf8");
  const compose = await fs.readFile(new URL("../compose.yaml", import.meta.url), "utf8");
  const walkthrough = await fs.readFile(new URL(
    "../../../guides/provider.md",
    import.meta.url,
  ), "utf8");
  const localModeBranchStart = operator.indexOf('publicEndpoint = "https://localhost:8443";');
  assert.ok(localModeBranchStart >= 0, "operator.mjs lost its local TLS endpoint");
  const localModeBranch = operator.slice(
    localModeBranchStart,
    operator.indexOf("} else {", localModeBranchStart),
  );
  assert.ok(
    localModeBranch.includes('httpBind = "127.0.0.1:8081";'),
    "local mode must bind the proxy HTTP loopback host port 127.0.0.1:8081",
  );
  assert.ok(
    localModeBranch.includes('httpsBind = "127.0.0.1:8443";'),
    "local mode must bind the proxy HTTPS loopback host port 127.0.0.1:8443",
  );
  assert.ok(
    operator.includes('"127.0.0.1:8081->8080/tcp", "127.0.0.1:8443->8443/tcp"'),
    "tls topology verification must require both loopback host port bindings",
  );
  const proxyPortsBlock = compose.slice(
    compose.indexOf("    ports:"),
    compose.indexOf("    environment:", compose.indexOf("    ports:")),
  );
  assert.ok(proxyPortsBlock.includes('"${ION_TLS_HTTP_BIND:?missing HTTP bind}:8080"'));
  assert.ok(proxyPortsBlock.includes('"${ION_TLS_HTTPS_BIND:?missing HTTPS bind}:8443"'));
  const providerBlock = compose.slice(
    compose.indexOf("  provider:\n"),
    compose.indexOf("  tls-proxy:\n"),
  );
  assert.doesNotMatch(providerBlock, /ports:/u);
  assert.ok(
    !walkthrough.includes("binds only `127.0.0.1:8443`"),
    "the walkthrough must not understate the local bind inventory",
  );
  const bindStatement = walkthrough.split("\n\n").find((paragraph) => paragraph.startsWith("Local TLS mode"));
  assert.ok(bindStatement, "the guide must describe local TLS port bindings");
  assert.ok(bindStatement.includes("127.0.0.1:8081"));
  assert.ok(bindStatement.includes("127.0.0.1:8443"));
});

function syntheticTlsTopology(providerImageId, proxyImageId, providerId) {
  return {
    schema: "ion.community-provider-tls-runtime-topology@0.1",
    provider: {
      image_id: providerImageId,
      image_reference: `ion-community-provider:0.1.0-alpha.1-${providerId}`,
      compose_config_sha256: "31".repeat(32),
      runtime_config_sha256: "32".repeat(32),
      health: "healthy",
      readonly_root: true,
      cap_drop: ["ALL"],
      cap_add: [],
      no_new_privileges: true,
      host_port_bindings: [],
      mounts: [
        { destination: "/run/ion-locks", read_only: false },
        { destination: "/run/secrets/ion-provider.seed", read_only: true },
        { destination: "/var/lib/ion-reference", read_only: false },
      ],
      networks: ["provider-private"],
      declared_mount_sources_currently_state_bound: true,
    },
    tls_proxy: {
      image_id: proxyImageId,
      image_reference: "caddy:2.10.2-alpine",
      compose_config_sha256: "41".repeat(32),
      runtime_config_sha256: "42".repeat(32),
      health: "healthy",
      readonly_root: true,
      cap_drop: ["ALL"],
      cap_add: ["NET_BIND_SERVICE"],
      no_new_privileges: true,
      host_port_bindings: [
        "127.0.0.1:8081->8080/tcp",
        "127.0.0.1:8443->8443/tcp",
      ],
      mounts: [
        { destination: "/config", read_only: false },
        { destination: "/data", read_only: false },
        { destination: "/etc/caddy/Caddyfile", read_only: true },
      ],
      networks: ["provider-private", "public-edge"],
      declared_mount_sources_currently_state_bound: true,
    },
    networks: { private_internal: true, edge_internal: false },
    caddy_configuration_validation: "caddy_validate_passed",
  };
}

function syntheticDeploymentInputs() {
  return Object.fromEntries([
    ["compose_source", "51"],
    ["operator_source", "52"],
    ["caddyfile", "53"],
    ["resolved_compose", "54"],
    ["public_state", "55"],
  ].map(([name, pair]) => [name, { byte_length: 128, sha256: pair.repeat(32) }]));
}

function syntheticTlsNetworkInspection(project, providerContainerId, tlsProxyContainerId) {
  const network = (logicalName, internal, members) => ({
    Name: `${project}_${logicalName}`,
    Internal: internal,
    Driver: "bridge",
    Scope: "local",
    Labels: {
      "com.docker.compose.project": project,
      "com.docker.compose.network": logicalName,
    },
    Containers: Object.fromEntries(members.map((containerId) => [containerId, {}])),
  });
  return [
    network("provider-private", true, [providerContainerId, tlsProxyContainerId]),
    network("public-edge", false, [tlsProxyContainerId]),
  ];
}

test("local TLS evidence binds declared responsibility, exact topology, and certificate expiry", async () => {
  const root = await fs.mkdtemp(join(tmpdir(), "ion-provider-tls-evidence-"));
  try {
    const state = join(root, "state");
    const publicState = await initializedState(state);
    assert.equal(publicState.schema, "ion.community-provider-local-state@0.2");
    assert.equal(publicState.certificate_owner_label, "Synthetic certificate custodian");
    assert.equal(
      publicState.certificate_expiry_responsibility_label,
      "Synthetic certificate expiry responder",
    );
    assert.equal(publicState.certificate_renewal_horizon_ms, 60 * 60 * 1_000);
    const publicTlsState = await initState({
      state: join(root, "public-state"),
      tlsMode: "public",
      operatorLabel: "Synthetic public provider test",
      certificateOwnerLabel: "Synthetic public certificate custodian",
      certificateExpiryResponsibilityLabel: "Synthetic public expiry responder",
      hostname: "provider.example.org",
      acmeEmail: null,
      providerSecretSource: null,
      confirmProviderId: null,
    });
    assert.equal(
      publicTlsState.certificate_renewal_horizon_ms,
      7 * 24 * 60 * 60 * 1_000,
    );

    const currentBuildInputs = await buildInputReceipt();
    const providerImageId = `sha256:${"21".repeat(32)}`;
    const proxyImageId = `sha256:${"22".repeat(32)}`;
    const imageReceipt = {
      schema: "ion.community-provider-image-receipt@0.1",
      release_version: "0.1.0-alpha.1",
      source_revision: publicState.source_revision,
      build_input_sha256: currentBuildInputs.sha256,
      build_input_file_count: currentBuildInputs.file_count,
      build_input_byte_length: currentBuildInputs.byte_length,
      local_image_id: providerImageId,
      registry_digest: null,
      evidence_state: "locally_observed_inputs_and_running_image_labels_match_not_reproducible_or_signed",
    };
    const runtimeObservation = {
      schema: "ion.community-provider-runtime-observation@0.1",
      container_id: "23".repeat(32),
      image_id: providerImageId,
      status: "running",
      image_reference: `ion-community-provider:0.1.0-alpha.1-${publicState.provider_id}`,
      compose_project: `ion-provider-${publicState.provider_id.slice(0, 12)}`,
      compose_service: "provider",
      release_version_label: "0.1.0-alpha.1",
      source_revision_label: publicState.source_revision,
      build_input_sha256_label: currentBuildInputs.sha256,
    };
    const topology = syntheticTlsTopology(providerImageId, proxyImageId, publicState.provider_id);
    const providerContainerId = "61".repeat(32);
    const tlsProxyContainerId = "62".repeat(32);
    const project = `ion-provider-${publicState.provider_id.slice(0, 12)}`;
    const networkInspection = syntheticTlsNetworkInspection(
      project,
      providerContainerId,
      tlsProxyContainerId,
    );
    const networkBoundary = validateTlsNetworkBoundary({
      inspected: networkInspection,
      project,
      providerContainerId,
      tlsProxyContainerId,
    });
    assert.deepEqual(networkBoundary, { private_internal: true, edge_internal: false });
    assert.equal(JSON.stringify(networkBoundary).includes(providerContainerId), false);
    const wrongNetworkLabel = structuredClone(networkInspection);
    wrongNetworkLabel[0].Labels["com.docker.compose.project"] = "ion-provider-000000000000";
    assert.throws(
      () => validateTlsNetworkBoundary({
        inspected: wrongNetworkLabel,
        project,
        providerContainerId,
        tlsProxyContainerId,
      }),
      /network labels/u,
    );
    const extraNetworkMember = structuredClone(networkInspection);
    extraNetworkMember[1].Containers["63".repeat(32)] = {};
    assert.throws(
      () => validateTlsNetworkBoundary({
        inspected: extraNetworkMember,
        project,
        providerContainerId,
        tlsProxyContainerId,
      }),
      /network membership/u,
    );
    const completedAtMs = 2_000_000_000_000;
    const localCaBytes = Buffer.from("synthetic stable local CA", "utf8");
    const tlsObservation = {
      schema: "ion.community-provider-tls-observation@0.1",
      provider_id: publicState.provider_id,
      public_endpoint: publicState.public_endpoint,
      observed_at_ms: completedAtMs - 1_000,
      certificate_not_after_ms: completedAtMs + 2 * 60 * 60 * 1_000,
      certificate_sha256_der: "24".repeat(32),
      trust_anchor: bindStableLocalTrustAnchor(localCaBytes, Buffer.from(localCaBytes)),
      verification: "node_tls_chain_and_hostname_verified",
    };
    const inputs = {
      publicState,
      imageReceipt,
      runtimeObservation,
      topology,
      deploymentInputs: syntheticDeploymentInputs(),
      currentBuildInputs,
      currentSourceRevision: publicState.source_revision,
      tlsObservation,
      completedAtMs,
    };
    const report = evaluateTlsEvidence(inputs);
    assert.equal(report.result, "pass");
    assert.equal(report.public_endpoint, "https://localhost:8443");
    assert.equal(report.containers.provider_image_id, providerImageId);
    assert.equal(report.containers.tls_proxy_image_id, proxyImageId);
    assert.equal(report.responsibility.declaration_status, "caller_declared_not_verified");
    assert.equal(report.responsibility.renewal_horizon_ms, 60 * 60 * 1_000);
    assert.equal(report.certificate.trust_anchor.source, "state_bound_local_ca");
    assert.notEqual(
      report.certificate.trust_anchor.sha256,
      createHash("sha256").update(localCaBytes).digest("hex"),
    );
    assert.doesNotMatch(JSON.stringify(report), /Synthetic certificate/u);
    assert.throws(
      () => bindStableLocalTrustAnchor(localCaBytes, Buffer.from("substituted local CA", "utf8")),
      /trust anchor changed/u,
    );

    const extraCapability = structuredClone(topology);
    extraCapability.tls_proxy.cap_add.push("SYS_ADMIN");
    assert.throws(
      () => evaluateTlsEvidence({ ...inputs, topology: extraCapability }),
      /capability add/u,
    );
    const remoteBind = structuredClone(topology);
    remoteBind.tls_proxy.host_port_bindings[1] = "0.0.0.0:8443->8443/tcp";
    assert.throws(
      () => evaluateTlsEvidence({ ...inputs, topology: remoteBind }),
      /host ports/u,
    );
    assert.throws(
      () => evaluateTlsEvidence({
        ...inputs,
        tlsObservation: {
          ...tlsObservation,
          certificate_not_after_ms: completedAtMs + 60 * 60 * 1_000 - 1,
        },
      }),
      /renewal horizon/u,
    );
    assert.throws(
      () => evaluateTlsEvidence({
        ...inputs,
        tlsObservation: {
          ...tlsObservation,
          trust_anchor: {
            source: "node_explicit_public_roots",
            byte_length: null,
            sha256: null,
          },
        },
      }),
      /trust anchor differs/u,
    );
    assert.throws(
      () => evaluateTlsEvidence({
        ...inputs,
        publicState: {
          ...publicState,
          certificate_renewal_horizon_ms: 7 * 24 * 60 * 60 * 1_000,
        },
      }),
      /current local provider state/u,
    );
    assert.throws(
      () => evaluateTlsEvidence({
        ...inputs,
        publicState: { ...publicState, public_endpoint: "https://localhost:8443/?redirect=1" },
      }),
      /canonical HTTPS origin/u,
    );
    assert.throws(
      () => validateTlsRuntimeTopology({
        ...topology,
        networks: { private_internal: false, edge_internal: false },
      }),
      /network topology/u,
    );
    const cli = spawnSync(process.execPath, [
      fileURLToPath(new URL("../operator.mjs", import.meta.url)),
      "tls-check", "--state", join(root, "missing-state"), "--observed-at-ms", "0",
    ], { encoding: "utf8" });
    assert.equal(cli.status, 1);
    assert.deepEqual(JSON.parse(cli.stdout), {
      schema: "ion.community-provider-tls-check@0.1",
      scope: "same_project_local_internal_caddy",
      result: "fail",
      failure_reason: "local_tls_verification_failed",
    });
    assert.equal(
      cli.stderr,
      "ion provider local TLS check refused; local detail suppressed\n",
    );
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("local TLS trust files refuse hard links and path aliases", async () => {
  const rawRoot = await fs.mkdtemp(join(tmpdir(), "ion-provider-tls-file-"));
  const root = await fs.realpath(rawRoot);
  try {
    await fs.mkdir(join(root, "tls/data/caddy/pki/authorities/local"), {
      recursive: true,
      mode: 0o700,
    });
    const certificate = join(root, "tls/data/caddy/pki/authorities/local/root.crt");
    await fs.writeFile(certificate, "synthetic local root", { mode: 0o600 });
    assert.equal(
      (await readStateBoundSingleLinkFile(
        root,
        "tls/data/caddy/pki/authorities/local/root.crt",
        1024,
        "synthetic local root",
      )).toString("utf8"),
      "synthetic local root",
    );
    const secondLink = join(root, "root-copy.crt");
    await fs.link(certificate, secondLink);
    await assert.rejects(
      readStateBoundSingleLinkFile(
        root,
        "tls/data/caddy/pki/authorities/local/root.crt",
        1024,
        "synthetic local root",
      ),
      /single-link/u,
    );
    await fs.unlink(secondLink);
    await fs.rename(certificate, `${certificate}.real`);
    await fs.symlink(`${certificate}.real`, certificate);
    await assert.rejects(
      readStateBoundSingleLinkFile(
        root,
        "tls/data/caddy/pki/authorities/local/root.crt",
        1024,
        "synthetic local root",
      ),
      /state-bound single-link/u,
    );
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("TLS topology preflight refuses aliased declared bind sources", async () => {
  const rawRoot = await fs.mkdtemp(join(tmpdir(), "ion-provider-tls-bind-source-"));
  const root = await fs.realpath(rawRoot);
  try {
    const state = join(root, "state");
    await initializedState(state);
    assert.equal(await validateTlsBindSources(state), true);
    const displaced = join(state, "provider-displaced");
    await fs.rename(join(state, "provider"), displaced);
    await fs.symlink(displaced, join(state, "provider"));
    await assert.rejects(
      validateTlsBindSources(state),
      /canonical path without a symlink alias/u,
    );
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

async function addProviderBinding(state, publicState) {
  await fs.mkdir(join(state, "provider/ops"), { recursive: true, mode: 0o700 });
  await fs.writeFile(
    join(state, "provider/ops/provider-instance.json"),
    JSON.stringify({
      schema: "ion.provider-instance-binding@0.1",
      provider_id: publicState.provider_id,
      provider_public_key_hex: publicState.provider_public_key_hex,
    }),
    { mode: 0o600 },
  );
}

function handoverPlan(outgoing, recipient, backupVerification) {
  return {
    schema: "ion.community-provider-handover-plan@0.1",
    transition_kind: "same_provider_custody_handover_readiness_check",
    provider_id: outgoing.provider_id,
    outgoing_operator_label_sha256: handoverFieldSha256(
      "outgoing-operator-label",
      outgoing.operator_label,
    ),
    recipient_operator_label_sha256: handoverFieldSha256(
      "recipient-operator-label",
      recipient.operator_label,
    ),
    outgoing_endpoint_sha256: handoverFieldSha256(
      "outgoing-endpoint",
      outgoing.public_endpoint,
    ),
    recipient_endpoint_sha256: handoverFieldSha256(
      "recipient-endpoint",
      recipient.public_endpoint,
    ),
    backup_manifest_sha256: backupVerification.manifest_sha256,
    backup_checksum_ledger_sha256: backupVerification.checksum_ledger_sha256,
    backup_tree_inventory_sha256: backupVerification.provider_tree_inventory_sha256,
    backup_verification_receipt_sha256: backupVerification.receipt_sha256,
    provider_key_disposition: "same_key_present_in_checked_states_no_succession",
    tls_credential_disposition: "recipient_control_declared_not_verified",
    host_access_disposition: "recipient_control_declared_not_verified",
    outgoing_access_disposition: "removal_declared_not_verified",
    outgoing_secret_disposition: "destruction_declared_unprovable",
    independence_status: "unverified",
    community_authority_claim: "none",
  };
}

async function createHandoverFixture(root) {
  const outgoingState = join(root, "handover-outgoing");
  const outgoing = await initializedState(
    outgoingState,
    null,
    null,
    "Outgoing synthetic operator",
  );
  await addProviderBinding(outgoingState, outgoing);
  await fs.mkdir(join(outgoingState, "provider/events"), { mode: 0o700 });
  await fs.writeFile(
    join(outgoingState, "provider/events/handover.cbor"),
    Buffer.from([1, 3, 5, 7]),
    { mode: 0o600 },
  );
  const backup = join(root, "handover-backup");
  await createBackup(outgoingState, backup, { assertInactive: async () => undefined });
  const verifiedBackup = await verifyBackup(backup);

  const recipientState = join(root, "handover-recipient");
  const recipient = await initializedState(
    recipientState,
    join(outgoingState, "secrets/provider.seed"),
    outgoing.provider_id,
    "Recipient synthetic operator",
  );
  await restoreBackup(recipientState, backup, {
    assertInactive: async () => undefined,
    confirmProviderId: outgoing.provider_id,
  });
  const plan = join(root, "handover-plan.json");
  await fs.writeFile(
    plan,
    `${JSON.stringify(handoverPlan(outgoing, recipient, verifiedBackup.verification), null, 2)}\n`,
    { mode: 0o600 },
  );
  return {
    outgoing,
    outgoingState,
    recipient,
    recipientState,
    backup,
    plan,
    observedAtMs: Date.now(),
  };
}

test("data-only backup restores only under the separately recovered provider key", async () => {
  const root = await fs.mkdtemp(join(tmpdir(), "ion-provider-operator-"));
  try {
    const originalRoot = join(root, "original");
    const original = await initializedState(originalRoot);
    await fs.mkdir(join(originalRoot, "provider/ops"), { recursive: true, mode: 0o700 });
    const binding = {
      schema: "ion.provider-instance-binding@0.1",
      provider_id: original.provider_id,
      provider_public_key_hex: original.provider_public_key_hex,
    };
    await fs.writeFile(
      join(originalRoot, "provider/ops/provider-instance.json"),
      JSON.stringify(binding),
      { mode: 0o600 },
    );
    await fs.mkdir(join(originalRoot, "provider/events"), { mode: 0o700 });
    await fs.writeFile(join(originalRoot, "provider/events/example.cbor"), Buffer.from([1, 2, 3]), { mode: 0o600 });

    const releaseLock = await acquireDataRootLock(originalRoot);
    await assert.rejects(
      createBackup(originalRoot, join(root, "locked-backup")),
      /already locked/u,
    );
    await releaseLock();
    const releaseReacquiredLock = await acquireDataRootLock(originalRoot);
    await releaseReacquiredLock();

    await fs.link(
      join(originalRoot, "provider/events/example.cbor"),
      join(originalRoot, "provider/events/example-hard-link.cbor"),
    );
    await assert.rejects(
      createBackup(originalRoot, join(root, "hard-link-backup")),
      /multiply linked/u,
    );
    await fs.unlink(join(originalRoot, "provider/events/example-hard-link.cbor"));

    const backupRoot = join(root, "backup");
    const manifest = await createBackup(originalRoot, backupRoot);
    assert.equal(manifest.provider_id, original.provider_id);
    const verifiedBackup = await verifyBackup(backupRoot);
    assert.equal(
      verifiedBackup.verification.schema,
      "ion.community-provider-backup-verification@0.1",
    );
    assert.equal(verifiedBackup.verification.backup_format_manifest_id, null);
    assert.match(verifiedBackup.verification.manifest_sha256, /^[0-9a-f]{64}$/u);
    assert.match(verifiedBackup.verification.checksum_ledger_sha256, /^[0-9a-f]{64}$/u);
    assert.match(verifiedBackup.verification.provider_tree_inventory_sha256, /^[0-9a-f]{64}$/u);
    assert.match(verifiedBackup.verification.receipt_sha256, /^[0-9a-f]{64}$/u);

    const unconfirmedImport = join(root, "unconfirmed-seed-import");
    await assert.rejects(
      initializedState(
        unconfirmedImport,
        join(originalRoot, "secrets/provider.seed"),
      ),
      /seed import requires --confirm-provider-id/u,
    );
    await assert.rejects(fs.access(unconfirmedImport), /ENOENT/u);
    const wrongConfirmationImport = join(root, "wrong-seed-import-confirmation");
    await assert.rejects(
      initializedState(
        wrongConfirmationImport,
        join(originalRoot, "secrets/provider.seed"),
        "00".repeat(32),
      ),
      /does not match the derived ProviderId/u,
    );
    await assert.rejects(fs.access(wrongConfirmationImport), /ENOENT/u);

    const wideBackup = join(root, "wide-backup");
    await fs.cp(backupRoot, wideBackup, { recursive: true });
    await fs.mkdir(join(wideBackup, "provider/extra-empty"));
    await assert.rejects(
      verifyBackup(wideBackup, {
        traversalLimits: {
          maxDepth: 4,
          maxDirectories: 8,
          maxEntriesPerDirectory: 2,
        },
      }),
      /per-directory entry bound/u,
    );

    const deepBackup = join(root, "deep-backup");
    await fs.cp(backupRoot, deepBackup, { recursive: true });
    await fs.mkdir(join(deepBackup, "provider/deep/one/two"), { recursive: true });
    await assert.rejects(
      verifyBackup(deepBackup, {
        traversalLimits: {
          maxDepth: 2,
          maxDirectories: 8,
          maxEntriesPerDirectory: 8,
        },
      }),
      /directory-depth bound/u,
    );
    if (process.platform !== "win32") {
      const outsideManifest = join(root, "outside-manifest.json");
      await fs.copyFile(join(backupRoot, "manifest.json"), outsideManifest);
      await fs.unlink(join(backupRoot, "manifest.json"));
      await fs.symlink(outsideManifest, join(backupRoot, "manifest.json"));
      await assert.rejects(verifyBackup(backupRoot));
      await fs.unlink(join(backupRoot, "manifest.json"));
      await fs.copyFile(outsideManifest, join(backupRoot, "manifest.json"));
      await fs.chmod(join(backupRoot, "manifest.json"), 0o600);
    }

    const tamperedBackup = join(root, "tampered-binding-backup");
    await fs.cp(backupRoot, tamperedBackup, { recursive: true });
    const tamperedBindingPath = join(tamperedBackup, "provider/ops/provider-instance.json");
    const tamperedBinding = JSON.parse(await fs.readFile(tamperedBindingPath, "utf8"));
    tamperedBinding.provider_public_key_hex = "00".repeat(32);
    await fs.writeFile(tamperedBindingPath, JSON.stringify(tamperedBinding), { mode: 0o600 });
    const tamperedDigest = createHash("sha256")
      .update(await fs.readFile(tamperedBindingPath))
      .digest("hex");
    const checksumPath = join(tamperedBackup, "SHA256SUMS");
    const checksums = (await fs.readFile(checksumPath, "utf8")).replace(
      /^[0-9a-f]{64}  provider\/ops\/provider-instance\.json$/mu,
      `${tamperedDigest}  provider/ops/provider-instance.json`,
    );
    await fs.writeFile(checksumPath, checksums, { mode: 0o600 });
    await assert.rejects(
      verifyBackup(tamperedBackup),
      /public key does not derive its ProviderId/u,
    );
    const tamperedDestination = join(root, "tampered-destination");
    await initializedState(
      tamperedDestination,
      join(originalRoot, "secrets/provider.seed"),
      original.provider_id,
    );
    await assert.rejects(
      restoreBackup(tamperedDestination, tamperedBackup, {
        confirmProviderId: original.provider_id,
      }),
      /public key does not derive its ProviderId/u,
    );
    assert.deepEqual(await fs.readdir(join(tamperedDestination, "provider")), []);

    const recoveredRoot = join(root, "recovered");
    await initializedState(
      recoveredRoot,
      join(originalRoot, "secrets/provider.seed"),
      original.provider_id,
    );
    let unconfirmedRestoreInactiveChecks = 0;
    await assert.rejects(
      restoreBackup(recoveredRoot, backupRoot, {
        assertInactive: async () => { unconfirmedRestoreInactiveChecks += 1; },
      }),
      /restore target confirmation/u,
    );
    assert.equal(unconfirmedRestoreInactiveChecks, 0);
    await restoreBackup(recoveredRoot, backupRoot, {
      confirmProviderId: original.provider_id,
    });
    assert.deepEqual(
      await fs.readFile(join(recoveredRoot, "provider/events/example.cbor")),
      Buffer.from([1, 2, 3]),
    );

    const wrongKeyRoot = join(root, "wrong-key");
    const wrongKey = await initializedState(wrongKeyRoot);
    await assert.rejects(
      restoreBackup(wrongKeyRoot, backupRoot, {
        confirmProviderId: wrongKey.provider_id,
      }),
      /does not match the separately recovered provider seed/u,
    );
    assert.deepEqual(await fs.readdir(join(wrongKeyRoot, "provider")), []);

    await fs.writeFile(join(backupRoot, "provider/events/example.cbor"), Buffer.from([9]));
    await assert.rejects(verifyBackup(backupRoot), /manifest counts|checksum mismatch/u);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("two-namespace same-provider backup restores, restarts both hosts, and refuses semantic tamper", async () => {
  const root = await fs.mkdtemp(join(tmpdir(), "ion-provider-namespace-backup-"));
  try {
    const state = join(root, "state");
    const publicState = await initializedState(state);
    await addProviderBinding(state, publicState);
    const seed = await fs.readFile(join(state, "secrets/provider.seed"));
    const signingKey = signingKeyFromSeed(seed.toString("hex"));
    assert.equal(signingKey.publicKeyHex, publicState.provider_public_key_hex);
    const allocations = [
      {
        profile_id: "ion.dev-namespace@0.2",
        namespace_id: "aa".repeat(32),
        max_events: 2,
        max_retained_bytes: 4_096,
      },
      {
        profile_id: "ion.dev-namespace@0.3",
        namespace_id: "bb".repeat(32),
        max_events: 3,
        max_retained_bytes: 8_192,
      },
    ].map((allocation) => ({
      ...allocation,
      partition_id: partitionId(
        publicState.provider_id,
        allocation.profile_id,
        allocation.namespace_id,
      ),
    }));
    const policyDocument = signDocument(POLICY_DOMAIN, {
      schema: "ion.provider-namespace-allocation@0.1",
      provider_id: publicState.provider_id,
      policy_nonce_hex: "01".repeat(32),
      previous_policy_id: null,
      allocations,
      statement:
        "provider-local namespace service allocation; no identity membership capability validity custody or authority",
    }, signingKey);
    const verifiedPolicy = verifyPolicy(
      policyDocument,
      publicState.provider_public_key_hex,
      { max_events: 10_000, max_total_data_bytes: 1024 * 1024 * 1024 },
    );
    const usageDirectory = join(state, "provider/ops/namespace-usage");
    await fs.mkdir(usageDirectory, { recursive: true, mode: 0o700 });
    const policyBytes = JSON.stringify(policyDocument);
    await fs.writeFile(
      join(state, "provider/ops/namespace-allocation.json"),
      policyBytes,
      { mode: 0o600 },
    );
    const usages = allocations.map((allocation, index) => ({
      schema: "ion.provider-namespace-usage@0.1",
      provider_id: publicState.provider_id,
      profile_id: allocation.profile_id,
      namespace_id: allocation.namespace_id,
      partition_id: allocation.partition_id,
      events: index + 1,
      retained_bytes: (index + 1) * 512,
      policy_id: verifiedPolicy.policyId,
    }));
    for (const usage of usages) {
      await fs.writeFile(
        join(usageDirectory, `${usage.partition_id}.json`),
        JSON.stringify(usage),
        { mode: 0o600 },
      );
    }

    const backup = join(root, "backup");
    const backupManifest = await createBackup(
      state,
      backup,
      { assertInactive: async () => undefined },
    );
    assert.equal(backupManifest.schema, "ion.community-provider-backup@0.1");
    assert.equal(backupManifest.scope, "locked same-provider filesystem recovery only");
    assert.ok(backupManifest.limitations.includes(
      "not a per-community archive or confidentiality boundary",
    ));
    const verifiedBackup = await verifyBackup(backup);
    assert.equal(
      verifiedBackup.verification.namespace_allocation_policy_id,
      verifiedPolicy.policyId,
    );
    assert.equal(verifiedBackup.verification.namespace_usage_records, 2);

    const relabelledBackup = join(root, "relabelled-backup");
    await fs.cp(backup, relabelledBackup, { recursive: true });
    const relabelledManifestPath = join(relabelledBackup, "manifest.json");
    const relabelledManifest = JSON.parse(await fs.readFile(relabelledManifestPath, "utf8"));
    relabelledManifest.limitations = relabelledManifest.limitations.filter(
      (limitation) => limitation !== "not a per-community archive or confidentiality boundary",
    );
    await fs.writeFile(
      relabelledManifestPath,
      `${JSON.stringify(relabelledManifest, null, 2)}\n`,
      { mode: 0o600 },
    );
    const relabelledManifestDigest = createHash("sha256")
      .update(await fs.readFile(relabelledManifestPath))
      .digest("hex");
    const relabelledChecksumsPath = join(relabelledBackup, "SHA256SUMS");
    const originalRelabelledChecksums = await fs.readFile(relabelledChecksumsPath, "utf8");
    const relabelledChecksums = originalRelabelledChecksums.replace(
      /^[0-9a-f]{64}  manifest\.json$/mu,
      `${relabelledManifestDigest}  manifest.json`,
    );
    assert.notEqual(
      relabelledChecksums,
      originalRelabelledChecksums,
      "relabelled manifest checksum entry was not replaced",
    );
    await fs.writeFile(relabelledChecksumsPath, relabelledChecksums, { mode: 0o600 });
    await assert.rejects(
      verifyBackup(relabelledBackup),
      /backup manifest is invalid or unsupported/u,
    );

    const restoredState = join(root, "restored-state");
    await initializedState(
      restoredState,
      join(state, "secrets/provider.seed"),
      publicState.provider_id,
    );
    await restoreBackup(restoredState, backup, {
      assertInactive: async () => undefined,
      confirmProviderId: publicState.provider_id,
    });
    for (const usage of usages) {
      assert.equal(
        await fs.readFile(
          join(restoredState, "provider/ops/namespace-usage", `${usage.partition_id}.json`),
          "utf8",
        ),
        JSON.stringify(usage),
      );
    }
    await restartRestoredRustProvider(restoredState);
    assert.equal(
      await fs.readFile(join(restoredState, "provider/ops/namespace-allocation.json"), "utf8"),
      policyBytes,
      "Rust provider restart changed the signed namespace policy",
    );
    for (const usage of usages) {
      assert.equal(
        await fs.readFile(
          join(restoredState, "provider/ops/namespace-usage", `${usage.partition_id}.json`),
          "utf8",
        ),
        JSON.stringify(usage),
        "provider restart changed an attributable namespace counter",
      );
    }

    const restoredNodeState = join(root, "restored-node-state");
    await initializedState(
      restoredNodeState,
      join(state, "secrets/provider.seed"),
      publicState.provider_id,
    );
    await restoreBackup(restoredNodeState, backup, {
      assertInactive: async () => undefined,
      confirmProviderId: publicState.provider_id,
    });
    await restartRestoredNodeProvider(restoredNodeState);
    assert.equal(
      await fs.readFile(
        join(restoredNodeState, "provider/ops/namespace-allocation.json"),
        "utf8",
      ),
      policyBytes,
      "Node provider restart changed the signed namespace policy",
    );
    for (const usage of usages) {
      assert.equal(
        await fs.readFile(
          join(
            restoredNodeState,
            "provider/ops/namespace-usage",
            `${usage.partition_id}.json`,
          ),
          "utf8",
        ),
        JSON.stringify(usage),
        "Node provider restart changed an attributable namespace counter",
      );
    }

    const tamperedBackup = join(root, "tampered-backup");
    await fs.cp(backup, tamperedBackup, { recursive: true });
    const tamperedUsageRelative = `provider/ops/namespace-usage/${usages[1].partition_id}.json`;
    const tamperedUsagePath = join(tamperedBackup, tamperedUsageRelative);
    const tamperedUsage = {
      ...usages[1],
      events: allocations[1].max_events + 1,
    };
    await fs.writeFile(tamperedUsagePath, JSON.stringify(tamperedUsage), { mode: 0o600 });
    const tamperedUsageDigest = createHash("sha256")
      .update(await fs.readFile(tamperedUsagePath))
      .digest("hex");
    const tamperedChecksumPath = join(tamperedBackup, "SHA256SUMS");
    const originalChecksums = await fs.readFile(tamperedChecksumPath, "utf8");
    const tamperedChecksums = originalChecksums.replace(
      new RegExp(`^[0-9a-f]{64}  ${tamperedUsageRelative}$`, "mu"),
      `${tamperedUsageDigest}  ${tamperedUsageRelative}`,
    );
    assert.notEqual(tamperedChecksums, originalChecksums, "tampered checksum entry was not replaced");
    await fs.writeFile(tamperedChecksumPath, tamperedChecksums, { mode: 0o600 });
    await assert.rejects(
      verifyBackup(tamperedBackup),
      /usage exceeds its signed allocation/u,
    );
    const tamperedDestination = join(root, "tampered-destination");
    await initializedState(
      tamperedDestination,
      join(state, "secrets/provider.seed"),
      publicState.provider_id,
    );
    await assert.rejects(
      restoreBackup(tamperedDestination, tamperedBackup, {
        assertInactive: async () => undefined,
        confirmProviderId: publicState.provider_id,
      }),
      /usage exceeds its signed allocation/u,
    );
    assert.deepEqual(await fs.readdir(join(tamperedDestination, "provider")), []);

    const firstUsagePath = join(usageDirectory, `${usages[0].partition_id}.json`);
    await fs.writeFile(firstUsagePath, JSON.stringify({
      ...usages[0],
      namespace_id: "cc".repeat(32),
    }), { mode: 0o600 });
    await assert.rejects(
      createBackup(state, join(root, "crossed-backup"), {
        assertInactive: async () => undefined,
      }),
      /usage names an unallocated namespace/u,
    );
    await fs.writeFile(firstUsagePath, JSON.stringify(usages[0]), { mode: 0o600 });
    const crossedFilename = join(usageDirectory, `${"cc".repeat(32)}.json`);
    await fs.rename(firstUsagePath, crossedFilename);
    await assert.rejects(
      createBackup(state, join(root, "misnamed-backup"), {
        assertInactive: async () => undefined,
      }),
      /usage filename does not bind its partition id/u,
    );
    await fs.rename(crossedFilename, firstUsagePath);
    await fs.unlink(join(state, "provider/ops/namespace-allocation.json"));
    await assert.rejects(
      createBackup(state, join(root, "downgraded-backup"), {
        assertInactive: async () => undefined,
      }),
      /namespace usage exists without its signed allocation policy/u,
    );
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("synthetic custody-readiness validation cannot resemble stopped operational evidence", async () => {
  const rawRoot = await fs.mkdtemp(join(tmpdir(), "ion-provider-handover-"));
  const root = await fs.realpath(rawRoot);
  try {
    const fixture = await createHandoverFixture(root);
    let inactiveChecks = 0;
    const report = await handoverCheckSyntheticForTest(
      {
        recipientState: fixture.recipientState,
        outgoingState: fixture.outgoingState,
        backup: fixture.backup,
        plan: fixture.plan,
        confirmProviderId: fixture.outgoing.provider_id,
        observedAtMs: fixture.observedAtMs,
      },
      {
        now: () => fixture.observedAtMs,
        assertInactive: async () => { inactiveChecks += 1; },
      },
    );
    assert.equal(inactiveChecks, 2);
    assert.equal(
      report.schema,
      "ion.community-provider-handover-synthetic-test-check@0.1",
    );
    assert.equal(report.result, "synthetic_validation_only_not_operational_evidence");
    assert.equal(
      report.scope,
      "synthetic_test_only_same_provider_custody_readiness_check",
    );
    assert.equal(report.provider_id, fixture.outgoing.provider_id);
    assert.equal(report.checks.both_provider_trees_match_verified_backup, true);
    assert.equal(report.checks.no_key_succession_claim, true);
    assert.equal(report.checks.both_provider_processes_reported_stopped, false);
    assert.equal(report.checks.synthetic_inactivity_callbacks_completed, true);
    assert.equal(report.declarations.custody_transfer_completion, "not_verified");
    assert.equal(report.declarations.outgoing_secret_disposition, "declared_unprovable");
    assert.equal(report.declarations.organisational_independence, "unverified");
    for (const [state, digestName] of [
      [fixture.outgoingState, "outgoing_public_state_sha256"],
      [fixture.recipientState, "recipient_public_state_sha256"],
    ]) {
      const bytes = await fs.readFile(join(state, "public/provider.json"));
      assert.equal(
        report.evidence[digestName],
        createHash("sha256").update(bytes).digest("hex"),
      );
    }
    const serialized = JSON.stringify(report);
    for (const secretOrLocalValue of [
      root,
      fixture.outgoing.operator_label,
      fixture.recipient.operator_label,
      fixture.outgoing.public_endpoint,
    ]) {
      assert.equal(serialized.includes(secretOrLocalValue), false);
    }
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("handover refuses changed keys, substituted plans, stale trees, and wrong target confirmation", async () => {
  const rawRoot = await fs.mkdtemp(join(tmpdir(), "ion-provider-handover-refusal-"));
  const root = await fs.realpath(rawRoot);
  try {
    const fixture = await createHandoverFixture(root);
    const base = {
      recipientState: fixture.recipientState,
      outgoingState: fixture.outgoingState,
      backup: fixture.backup,
      plan: fixture.plan,
      confirmProviderId: fixture.outgoing.provider_id,
      observedAtMs: fixture.observedAtMs,
    };
    const syntheticRuntime = {
      now: () => fixture.observedAtMs,
      assertInactive: async () => undefined,
    };
    const syntheticCheck = (options) => handoverCheckSyntheticForTest(
      options,
      syntheticRuntime,
    );
    await assert.rejects(
      handoverCheck({ ...base, nowMs: fixture.observedAtMs }),
      /does not accept injected runtime controls/u,
    );
    await assert.rejects(
      syntheticCheck({ ...base, confirmProviderId: "00".repeat(32) }),
      /confirmation does not match/u,
    );

    const changedKeyState = join(root, "changed-key-recipient");
    await initializedState(
      changedKeyState,
      null,
      null,
      "Different-key synthetic operator",
    );
    await assert.rejects(
      syntheticCheck({ ...base, recipientState: changedKeyState }),
      /changed provider key creates a new ProviderId/u,
    );

    const substitutedPlan = join(root, "substituted-plan.json");
    const plan = JSON.parse(await fs.readFile(fixture.plan, "utf8"));
    plan.recipient_endpoint_sha256 = "11".repeat(32);
    await fs.writeFile(substitutedPlan, `${JSON.stringify(plan, null, 2)}\n`, { mode: 0o600 });
    await assert.rejects(
      syntheticCheck({ ...base, plan: substitutedPlan }),
      /does not bind the exact operators, endpoints, or backup/u,
    );

    for (const [field, digest] of [
      ["backup_tree_inventory_sha256", "12".repeat(32)],
      ["backup_verification_receipt_sha256", "13".repeat(32)],
    ]) {
      const substitutedBackupPlan = join(root, `substituted-${field}.json`);
      const changedPlan = JSON.parse(await fs.readFile(fixture.plan, "utf8"));
      changedPlan[field] = digest;
      await fs.writeFile(
        substitutedBackupPlan,
        `${JSON.stringify(changedPlan, null, 2)}\n`,
        { mode: 0o600 },
      );
      await assert.rejects(
        syntheticCheck({ ...base, plan: substitutedBackupPlan }),
        /does not bind the exact operators, endpoints, or backup/u,
      );
    }

    const recipientEnvironmentPath = join(fixture.recipientState, ".env");
    const recipientEnvironment = await fs.readFile(recipientEnvironmentPath, "utf8");
    const substitutedEnvironment = recipientEnvironment.replace(
      `ION_STATE_DIR=${JSON.stringify(fixture.recipientState)}`,
      `ION_STATE_DIR=${JSON.stringify(fixture.outgoingState)}`,
    );
    assert.notEqual(substitutedEnvironment, recipientEnvironment);
    await fs.writeFile(recipientEnvironmentPath, substitutedEnvironment, { mode: 0o600 });
    await assert.rejects(
      syntheticCheck(base),
      /deployment environment does not declare the initialized provider candidate/u,
    );
    await fs.writeFile(recipientEnvironmentPath, recipientEnvironment, { mode: 0o600 });

    let freshnessClockReads = 0;
    await assert.rejects(
      handoverCheckSyntheticForTest(base, {
        now: () => {
          freshnessClockReads += 1;
          return freshnessClockReads === 1
            ? fixture.observedAtMs
            : fixture.observedAtMs + (5 * 60 * 1_000) + 1;
        },
        assertInactive: async () => undefined,
      }),
      /observed time must be within five minutes/u,
    );
    assert.equal(freshnessClockReads, 2);

    const drift = join(fixture.recipientState, "provider/drift.bin");
    await fs.writeFile(drift, Buffer.from([9]), { mode: 0o600 });
    await assert.rejects(
      syntheticCheck(base),
      /do not both match the exact verified backup/u,
    );
    await fs.unlink(drift);

    await assert.rejects(
      main([
        "stop", "--state", fixture.outgoingState, "--confirm-stop",
        "--confirm-provider-id", "22".repeat(32),
      ]),
      /stop target confirmation does not match/u,
    );
    const outgoingEnvironmentPath = join(fixture.outgoingState, ".env");
    const outgoingEnvironment = await fs.readFile(outgoingEnvironmentPath, "utf8");
    const wrongStopEnvironment = outgoingEnvironment.replace(
      `ION_STATE_DIR=${JSON.stringify(fixture.outgoingState)}`,
      `ION_STATE_DIR=${JSON.stringify(fixture.recipientState)}`,
    );
    assert.notEqual(wrongStopEnvironment, outgoingEnvironment);
    await fs.writeFile(outgoingEnvironmentPath, wrongStopEnvironment, { mode: 0o600 });
    await assert.rejects(
      main([
        "stop", "--state", fixture.outgoingState, "--confirm-stop",
        "--confirm-provider-id", fixture.outgoing.provider_id,
      ]),
      /deployment environment does not declare the initialized provider candidate/u,
    );
    await fs.writeFile(outgoingEnvironmentPath, outgoingEnvironment, { mode: 0o600 });

    const cliAlias = join(root, "cli-recipient-alias");
    await fs.symlink(fixture.recipientState, cliAlias);
    const stdout = [];
    const stderr = [];
    const originalStdoutWrite = process.stdout.write;
    const originalStderrWrite = process.stderr.write;
    const originalExitCode = process.exitCode;
    try {
      process.stdout.write = (chunk) => { stdout.push(String(chunk)); return true; };
      process.stderr.write = (chunk) => { stderr.push(String(chunk)); return true; };
      await main([
        "handover-check", "--state", cliAlias,
        "--outgoing-state", fixture.outgoingState,
        "--backup", fixture.backup,
        "--handover-plan", fixture.plan,
        "--confirm-provider-id", fixture.outgoing.provider_id,
        "--observed-at-ms", String(fixture.observedAtMs),
      ]);
    } finally {
      process.stdout.write = originalStdoutWrite;
      process.stderr.write = originalStderrWrite;
      process.exitCode = originalExitCode;
    }
    assert.equal(
      stdout.join(""),
      `${JSON.stringify({
        schema: "ion.community-provider-handover-check@0.1",
        scope: "same_project_local_same_provider_custody_readiness_check",
        result: "fail",
        failure_reason: "handover_verification_failed",
      })}\n`,
    );
    assert.equal(
      stderr.join(""),
      "ion provider handover check refused; local detail suppressed\n",
    );
    const cliOutput = `${stdout.join("")}\n${stderr.join("")}`;
    for (const sensitiveValue of [
      root,
      fixture.outgoing.operator_label,
      fixture.recipient.operator_label,
      fixture.outgoing.public_endpoint,
    ]) {
      assert.equal(cliOutput.includes(sensitiveValue), false);
    }
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("handover paths reject aliases, nesting, and permissive plans", async () => {
  const rawRoot = await fs.mkdtemp(join(tmpdir(), "ion-provider-handover-paths-"));
  const root = await fs.realpath(rawRoot);
  try {
    const outgoing = join(root, "outgoing");
    const recipient = join(root, "recipient");
    const backup = join(root, "backup");
    const plan = join(root, "plan.json");
    for (const path of [outgoing, recipient, backup]) await fs.mkdir(path, { mode: 0o700 });
    await fs.writeFile(plan, "{}", { mode: 0o600 });
    assert.deepEqual(
      await resolveHandoverPaths(recipient, outgoing, backup, plan),
      { recipientState: recipient, outgoingState: outgoing, backup, plan },
    );

    const nestedBackup = join(recipient, "backup");
    await fs.mkdir(nestedBackup, { mode: 0o700 });
    await assert.rejects(
      resolveHandoverPaths(recipient, outgoing, nestedBackup, plan),
      /distinct non-nested canonical trees/u,
    );

    const alias = join(root, "recipient-alias");
    await fs.symlink(recipient, alias);
    await assert.rejects(
      resolveHandoverPaths(alias, outgoing, backup, plan),
      /canonical path without a symlink alias/u,
    );

    if (process.platform !== "win32") {
      const permissivePlan = join(root, "permissive-plan.json");
      await fs.writeFile(permissivePlan, "{}", { mode: 0o644 });
      await assert.rejects(
        resolveHandoverPaths(recipient, outgoing, backup, permissivePlan),
        /deny every group and other permission/u,
      );
    }
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("ordered data-root lock cleanup releases every acquired lock in reverse order", async () => {
  const events = [];
  await assert.rejects(
    withOrderedDataRootLocks(
      ["z-state", "a-state"],
      async () => {
        events.push("work");
        throw new Error("synthetic work refusal");
      },
      async (state) => {
        events.push(`acquire:${state}`);
        return async () => {
          events.push(`release:${state}`);
          if (state === "z-state") throw new Error("synthetic release refusal");
        };
      },
    ),
    (error) => error instanceof AggregateError
      && error.errors.some((entry) => entry?.message === "synthetic work refusal")
      && error.errors.some((entry) => entry?.message === "synthetic release refusal"),
  );
  assert.deepEqual(events, [
    "acquire:a-state",
    "acquire:z-state",
    "work",
    "release:z-state",
    "release:a-state",
  ]);
});

test("build inputs are digest-bound and active Compose states fail closed", async () => {
  const first = await buildInputReceipt();
  const second = await buildInputReceipt();
  assert.deepEqual(first, second);
  assert.match(first.sha256, /^[0-9a-f]{64}$/u);
  assert.ok(first.file_count > 2);
  requireInactiveComposeStatuses([]);
  requireInactiveComposeStatuses(["exited"]);
  for (const state of ["running", "restarting", "paused", "created", "removing", "dead"]) {
    assert.throws(() => requireInactiveComposeStatuses([state]), new RegExp(state, "u"));
  }
});

test("maintenance evidence binds backup, monitor, lifecycle, TLS, and current image", async () => {
  const root = await fs.mkdtemp(join(tmpdir(), "ion-provider-maintenance-"));
  try {
    const stateRoot = join(root, "state");
    const publicState = await initializedState(stateRoot);
    await fs.mkdir(join(stateRoot, "provider/ops"), { recursive: true, mode: 0o700 });
    const binding = {
      schema: "ion.provider-instance-binding@0.1",
      provider_id: publicState.provider_id,
      provider_public_key_hex: publicState.provider_public_key_hex,
    };
    await fs.writeFile(
      join(stateRoot, "provider/ops/provider-instance.json"),
      JSON.stringify(binding),
      { mode: 0o600 },
    );
    const backupRoot = join(root, "backup");
    const backupManifest = await createBackup(stateRoot, backupRoot);
    const backup = await verifyBackup(backupRoot);
    const observedAtMs = Date.parse(backupManifest.created_at) + 1_000;
    const manifestId = "11".repeat(32);
    const currentBuildInputs = await buildInputReceipt();
    const currentSourceRevision = "22".repeat(20);
    const expectation = {
      schema: "ion.provider-monitor-expectation@0.1",
      provider_id: publicState.provider_id,
      manifest_id: manifestId,
      allowed_modes: ["normal", "read_only"],
      admission_required: true,
    };
    const monitorSample = {
      schema: "ion.provider-monitor-sample@0.1",
      scope: "one_shot_provider_local",
      result: "pass",
      failure_reason: null,
      provider_binding_verified: true,
      manifest_binding_verified: true,
      signed_status_verified: true,
      mode: "read_only",
      admission_required: true,
      read_ready: true,
      write_ready: false,
      negotiation_verified: true,
      exit_probe_verified: true,
    };
    const lifecycleReport = {
      schema: "ion.provider-lifecycle-report@0.1",
      provider_id: publicState.provider_id,
      manifest_id: manifestId,
      mode: "dry_run",
      observed_at_ms: observedAtMs - 500,
      managed: 1,
      checked: 1,
      integrity_failed: 0,
      purge_eligible: 0,
      purged: 0,
      control_status: "valid",
      recovery_status: "restored_preimage",
      limitations: [
        "local_primary_copy_only",
        "provider_clock_not_core_time",
        "self_check_not_custody_audit",
        "no_backup_or_universal_deletion_proof",
      ],
    };
    const imageReceipt = {
      schema: "ion.community-provider-image-receipt@0.1",
      release_version: "0.1.0-alpha.1",
      source_revision: currentSourceRevision,
      build_input_sha256: currentBuildInputs.sha256,
      build_input_file_count: currentBuildInputs.file_count,
      build_input_byte_length: currentBuildInputs.byte_length,
      local_image_id: `sha256:${"33".repeat(32)}`,
      registry_digest: null,
      evidence_state: "locally_observed_inputs_and_running_image_labels_match_not_reproducible_or_signed",
    };
    const runtimeObservation = {
      schema: "ion.community-provider-runtime-observation@0.1",
      container_id: "77".repeat(32),
      image_id: imageReceipt.local_image_id,
      status: "running",
      image_reference: `ion-community-provider:0.1.0-alpha.1-${publicState.provider_id}`,
      compose_project: `ion-provider-${publicState.provider_id.slice(0, 12)}`,
      compose_service: "provider",
      release_version_label: "0.1.0-alpha.1",
      source_revision_label: currentSourceRevision,
      build_input_sha256_label: currentBuildInputs.sha256,
    };
    const tlsObservation = {
      schema: "ion.community-provider-tls-observation@0.1",
      provider_id: publicState.provider_id,
      public_endpoint: publicState.public_endpoint,
      observed_at_ms: observedAtMs,
      certificate_not_after_ms: observedAtMs + 2 * 60 * 60 * 1_000,
      certificate_sha256_der: "44".repeat(32),
      trust_anchor: {
        source: "state_bound_local_ca",
        byte_length: 1_024,
        sha256: "45".repeat(32),
      },
      verification: "node_tls_chain_and_hostname_verified",
    };
    const inputs = {
      publicState,
      backup,
      imageReceipt,
      runtimeObservation,
      currentBuildInputs,
      currentSourceRevision,
      expectation,
      monitorSample,
      lifecycleReport,
      tlsObservation,
      observedAtMs,
    };
    const report = evaluateMaintenanceEvidence(inputs);
    assert.equal(report.result, "pass");
    assert.equal(report.provider_id, publicState.provider_id);
    assert.equal(report.manifest_id, manifestId);
    assert.equal(report.checks.same_provider_backup_verified, true);
    assert.equal(report.checks.running_declared_provider_container_bound, true);
    assert.equal(report.checks.exact_exit_probe_passed, true);
    assert.equal(report.checks.upgrade_preflight_inputs_bound, true);
    assert.equal(report.thresholds.minimum_certificate_remaining_ms, 60 * 60 * 1_000);
    assert.equal(report.tls_trust_anchor.sha256, "45".repeat(32));

    const publicMaintenanceState = {
      ...publicState,
      tls_mode: "public",
      public_endpoint: "https://provider.example.org",
      certificate_renewal_horizon_ms: 7 * 24 * 60 * 60 * 1_000,
    };
    const publicMaintenanceReport = evaluateMaintenanceEvidence({
      ...inputs,
      publicState: publicMaintenanceState,
      tlsObservation: {
        ...tlsObservation,
        public_endpoint: publicMaintenanceState.public_endpoint,
        certificate_not_after_ms: observedAtMs + 8 * 24 * 60 * 60 * 1_000,
        trust_anchor: {
          source: "node_explicit_public_roots",
          byte_length: null,
          sha256: null,
        },
      },
    });
    assert.equal(
      publicMaintenanceReport.thresholds.minimum_certificate_remaining_ms,
      7 * 24 * 60 * 60 * 1_000,
    );

    assert.throws(
      () => evaluateMaintenanceEvidence({
        ...inputs,
        lifecycleReport: { ...lifecycleReport, integrity_failed: 1 },
      }),
      /integrity failure/u,
    );
    assert.throws(
      () => evaluateMaintenanceEvidence({
        ...inputs,
        lifecycleReport: { ...lifecycleReport, manifest_id: "66".repeat(32) },
      }),
      /provider, manifest, key, or endpoint boundary/u,
    );
    assert.throws(
      () => evaluateMaintenanceEvidence({
        ...inputs,
        tlsObservation: {
          ...tlsObservation,
          certificate_not_after_ms: observedAtMs + 60 * 60 * 1_000 - 1,
        },
      }),
      /renewal horizon/u,
    );
    assert.throws(
      () => evaluateMaintenanceEvidence({
        ...inputs,
        imageReceipt: { ...imageReceipt, build_input_sha256: "55".repeat(32) },
      }),
      /differs from the current candidate inputs/u,
    );
    assert.throws(
      () => evaluateMaintenanceEvidence({
        ...inputs,
        runtimeObservation: { ...runtimeObservation, image_id: `sha256:${"88".repeat(32)}` },
      }),
      /runtime container differs/u,
    );
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("maintenance paths reject aliases, overlap, and permissive monitor policy files", async () => {
  const rawRoot = await fs.mkdtemp(join(tmpdir(), "ion-provider-maintenance-paths-"));
  const root = await fs.realpath(rawRoot);
  try {
    const state = join(root, "state");
    const backup = join(root, "backup");
    const expectation = join(root, "monitor.json");
    await fs.mkdir(state, { mode: 0o700 });
    await fs.mkdir(backup, { mode: 0o700 });
    await fs.writeFile(expectation, "{}", { mode: 0o600 });
    assert.deepEqual(
      await resolveMaintenancePaths(state, backup, expectation),
      { state, backup, expectation },
    );

    const nestedBackup = join(state, "nested-backup");
    await fs.mkdir(nestedBackup, { mode: 0o700 });
    await assert.rejects(
      resolveMaintenancePaths(state, nestedBackup, expectation),
      /separate canonical trees/u,
    );

    const alias = join(root, "state-alias");
    await fs.symlink(state, alias);
    await assert.rejects(
      resolveMaintenancePaths(alias, backup, expectation),
      /canonical path without a symlink alias/u,
    );

    const parentAlias = join(root, "parent-alias");
    await fs.symlink(root, parentAlias);
    await assert.rejects(
      resolveMaintenancePaths(join(parentAlias, "state"), backup, expectation),
      /canonical path without a symlink alias/u,
    );

    const policyAlias = join(root, "monitor-alias.json");
    await fs.symlink(expectation, policyAlias);
    await assert.rejects(
      resolveMaintenancePaths(state, backup, policyAlias),
      /single-link regular file/u,
    );

    const policyHardLink = join(root, "monitor-hard-link.json");
    await fs.link(expectation, policyHardLink);
    await assert.rejects(
      resolveMaintenancePaths(state, backup, expectation),
      /single-link regular file/u,
    );
    await fs.unlink(policyHardLink);

    const insidePolicy = join(state, "monitor.json");
    await fs.writeFile(insidePolicy, "{}", { mode: 0o600 });
    await assert.rejects(
      resolveMaintenancePaths(state, backup, insidePolicy),
      /outside live state and backup trees/u,
    );

    if (process.platform !== "win32") {
      const permissive = join(root, "permissive.json");
      await fs.writeFile(permissive, "{}", { mode: 0o644 });
      await assert.rejects(
        resolveMaintenancePaths(state, backup, permissive),
        /deny every group and other permission/u,
      );
    }
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
