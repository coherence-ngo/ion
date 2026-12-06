package org.ionprotocol.community_client

import android.app.Activity
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

@TauriPlugin
class VaultCredentialPlugin(private val activity: Activity) : Plugin(activity) {
  private external fun nativeAcquireCredentialScratch(
    token: Long,
    keySlotId: ByteArray,
    vaultBindingId: ByteArray,
    mode: Int,
  ): ByteBuffer?

  private external fun nativeAcceptWrappedCredential(
    token: Long,
    keySlotId: ByteArray,
    vaultBindingId: ByteArray,
    iv: ByteArray,
    ciphertextAndTag: ByteArray,
  ): Boolean

  private external fun nativeCopyWrapperForUnlock(
    token: Long,
    keySlotId: ByteArray,
    vaultBindingId: ByteArray,
  ): ByteArray?

  private external fun nativeAcceptUnlockedCredential(
    token: Long,
    keySlotId: ByteArray,
    vaultBindingId: ByteArray,
    writtenLength: Int,
  ): Boolean

  private external fun nativeCancelCredentialOperation(
    token: Long,
    keySlotId: ByteArray,
    vaultBindingId: ByteArray,
  ): Boolean

  private val stateLock = Any()
  private var activeOperation: ActiveOperation? = null
  private var pendingProvisioning: CredentialContext? = null
  private var pendingActionInProgress = false
  private var recoveryRequired = !AndroidStorageBootstrap.initialize(activity)

  @Command
  fun inspectSupport(invoke: Invoke) {
    val context = parseContext(invoke, MODE_INSPECT, allowEmpty = true)
    if (context == null) {
      resolve(invoke, STATUS_REJECTED, BACKING_UNKNOWN, ERROR_REJECTED)
      return
    }
    try {
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
        resolve(invoke, STATUS_UNAVAILABLE, BACKING_UNKNOWN, ERROR_UNAVAILABLE)
        return
      }
      inspectSupportApi30(invoke, context)
    } finally {
      context.clear()
    }
  }

  @Command
  fun wrapCredential(invoke: Invoke) {
    val context = parseContext(invoke, MODE_WRAP, allowEmpty = false)
    if (context == null) {
      resolve(invoke, STATUS_REJECTED, BACKING_UNKNOWN, ERROR_REJECTED)
      return
    }
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
      val cancelled = cancelNative(context)
      context.clear()
      resolve(
        invoke,
        if (cancelled) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
        BACKING_UNKNOWN,
        if (cancelled) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
      )
      return
    }
    wrapCredentialApi30(invoke, context)
  }

  @Command
  fun unlockCredential(invoke: Invoke) {
    val context = parseContext(invoke, MODE_UNLOCK, allowEmpty = false)
    if (context == null) {
      resolve(invoke, STATUS_REJECTED, BACKING_UNKNOWN, ERROR_REJECTED)
      return
    }
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
      val cancelled = cancelNative(context)
      context.clear()
      resolve(
        invoke,
        if (cancelled) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
        BACKING_UNKNOWN,
        if (cancelled) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
      )
      return
    }
    unlockCredentialApi30(invoke, context)
  }

  @Command
  fun acknowledgeProvisioningCommit(invoke: Invoke) {
    val context = parseContext(invoke, MODE_ACKNOWLEDGE, allowEmpty = false)
    if (context == null) {
      resolve(invoke, STATUS_REJECTED, BACKING_UNKNOWN, ERROR_REJECTED)
      return
    }
    try {
      val pending = claimPendingAction(context)
      if (pending == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
        failPendingAction()
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }
      val alias = aliasFor(pending)
      val keyStore = loadKeyStore()
      val inventory = reservedAliases(keyStore)
      val aliasKey = validatedAliasKey(keyStore, alias)
      if (inventory != listOf(alias) || aliasKey == null) {
        failPendingAction()
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }
      val backing = backingForKeyInfo(aliasKey.keyInfo)
      synchronized(stateLock) {
        if (pendingProvisioning === pending && activeOperation == null && pendingActionInProgress && !recoveryRequired) {
          pendingProvisioning = null
          pendingActionInProgress = false
        } else {
          pendingActionInProgress = false
          recoveryRequired = true
        }
      }
      if (isRecoveryRequired()) {
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
      } else {
        pending.clear()
        resolve(invoke, STATUS_PROVISIONING_COMMITTED, backing, null)
      }
    } catch (_: Exception) {
      failPendingAction()
      resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
    } finally {
      context.clear()
    }
  }

  @Command
  fun rollbackProvisioningAlias(invoke: Invoke) {
    val context = parseContext(invoke, MODE_ROLLBACK, allowEmpty = false)
    if (context == null) {
      resolve(invoke, STATUS_REJECTED, BACKING_UNKNOWN, ERROR_REJECTED)
      return
    }
    try {
      val pending = claimPendingAction(context)
      if (pending == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
        failPendingAction()
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }
      if (!deleteExactOnlyAlias(pending)) {
        failPendingAction()
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }
      synchronized(stateLock) {
        if (pendingProvisioning === pending && activeOperation == null && pendingActionInProgress && !recoveryRequired) {
          pendingProvisioning = null
          pendingActionInProgress = false
        } else {
          pendingActionInProgress = false
          recoveryRequired = true
        }
      }
      if (isRecoveryRequired()) {
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
      } else {
        pending.clear()
        resolve(invoke, STATUS_PROVISIONING_ROLLED_BACK, BACKING_NOT_APPLICABLE, null)
      }
    } catch (_: Exception) {
      failPendingAction()
      resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
    } finally {
      context.clear()
    }
  }

  override fun onDestroy(activity: AppCompatActivity) {
    val (active, pending) = synchronized(stateLock) {
      val active = activeOperation
      val pending = pendingProvisioning
      activeOperation = null
      pendingProvisioning = null
      pendingActionInProgress = false
      if (active != null || pending != null) recoveryRequired = true
      active to pending
    }
    // A lifecycle boundary may cancel native scratch, but it must never erase
    // the alias that proves an interrupted post-creation provisioning attempt.
    active?.let {
      cancelNative(it.context)
      clearOperation(it)
    }
    pending?.clear()
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun inspectSupportApi30(invoke: Invoke, context: CredentialContext) {
    try {
      val keyStore = loadKeyStore()
      val aliases = reservedAliases(keyStore)
      val expectsEmpty = context.isEmptySentinel()
      val expectedAlias = if (expectsEmpty) null else aliasFor(context)
      val snapshot = supportSnapshot(context)
      if (snapshot.recovery || snapshot.contextMismatch) {
        latchRecovery()
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }

      val inventoryMatches = when {
        snapshot.provisioning && snapshot.wrapBeforeAlias -> aliases.isEmpty()
        snapshot.provisioning && snapshot.wrapMayHaveAlias ->
          aliases.isEmpty() || (expectedAlias != null && aliases == listOf(expectedAlias))
        expectsEmpty -> aliases.isEmpty()
        else -> expectedAlias != null && aliases == listOf(expectedAlias)
      }
      if (!inventoryMatches) {
        latchRecovery()
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }

      val aliasKey = if (expectedAlias != null && aliases == listOf(expectedAlias)) {
        validatedAliasKey(keyStore, expectedAlias)
      } else {
        null
      }
      if (expectedAlias != null && aliases.isNotEmpty() && aliasKey == null) {
        latchRecovery()
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }
      val backing = aliasKey?.let { backingForKeyInfo(it.keyInfo) } ?: BACKING_UNKNOWN
      if (strongBiometricAvailable()) {
        resolve(
          invoke,
          if (snapshot.provisioning) STATUS_PROVISIONING else STATUS_AVAILABLE,
          backing,
          null,
        )
      } else {
        // On API 30+ an empty sentinel reaches this branch only after the
        // complete reserved prefix was proved empty. `not_applicable`
        // distinguishes that evidence from the pre-30 early return, which has
        // not inspected the prefix and therefore retains `unknown` backing.
        val unavailableBacking = if (expectsEmpty) BACKING_NOT_APPLICABLE else backing
        resolve(invoke, STATUS_UNAVAILABLE, unavailableBacking, ERROR_UNAVAILABLE)
      }
    } catch (_: Exception) {
      resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
    }
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun wrapCredentialApi30(invoke: Invoke, context: CredentialContext) {
    val operation = reserveOperation(context, OperationKind.WRAP)
    if (operation == null) {
      val released = releaseUnreservedNativeOperation(context)
      context.clear()
      val recovery = isRecoveryRequired() || !released
      resolve(
        invoke,
        if (recovery) STATUS_RECOVERY_REQUIRED else STATUS_PROVISIONING,
        BACKING_UNKNOWN,
        if (recovery) ERROR_RECOVERY_REQUIRED else ERROR_BUSY,
      )
      return
    }
    try {
      val keyStore = loadKeyStore()
      if (reservedAliases(keyStore).isNotEmpty()) {
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }
      if (!strongBiometricAvailable()) {
        val clean = finishActiveWithCancel(operation, requireEmptyInventory = true)
        resolve(
          invoke,
          if (clean) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
          BACKING_UNKNOWN,
          if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
        )
        return
      }
      val alias = aliasFor(context)
      if (!markAliasCreationAttempted(operation)) {
        throw IllegalStateException("operation changed before alias creation")
      }
      generateWrappingKey(alias)
      val createdKeyStore = loadKeyStore()
      val aliasKey = validatedAliasKey(createdKeyStore, alias)
      if (reservedAliases(createdKeyStore) != listOf(alias) || aliasKey == null) {
        throw IllegalStateException("generated alias did not match the fixed policy")
      }
      if (!markAliasCreated(operation)) {
        throw IllegalStateException("operation changed after alias creation")
      }
      val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
      cipher.init(Cipher.ENCRYPT_MODE, aliasKey.key)
      val backing = backingForKeyInfo(aliasKey.keyInfo)
      authenticate(
        operation,
        cipher,
        "Confirm vault setup",
        onSuccess = { authenticatedCipher ->
          completeWrap(invoke, operation, authenticatedCipher, backing)
        },
        onError = { cancelled ->
          val clean = rollbackFailedWrap(operation)
          resolve(
            invoke,
            if (clean && cancelled) STATUS_CANCELLED else if (clean) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
            backing,
            if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
          )
        },
      )
    } catch (_: Exception) {
      val clean = rollbackFailedWrap(operation)
      resolve(
        invoke,
        if (clean) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
        BACKING_UNKNOWN,
        if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
      )
    }
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun unlockCredentialApi30(invoke: Invoke, context: CredentialContext) {
    val operation = reserveOperation(context, OperationKind.UNLOCK)
    if (operation == null) {
      val released = releaseUnreservedNativeOperation(context)
      context.clear()
      val recovery = isRecoveryRequired() || !released
      resolve(
        invoke,
        if (recovery) STATUS_RECOVERY_REQUIRED else STATUS_PROVISIONING,
        BACKING_UNKNOWN,
        if (recovery) ERROR_RECOVERY_REQUIRED else ERROR_BUSY,
      )
      return
    }
    var wrapper: ByteArray? = null
    var iv: ByteArray? = null
    try {
      val alias = aliasFor(context)
      val keyStore = loadKeyStore()
      val aliasKey = validatedAliasKey(keyStore, alias)
      if (reservedAliases(keyStore) != listOf(alias) || aliasKey == null) {
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
        return
      }
      val backing = backingForKeyInfo(aliasKey.keyInfo)
      if (!strongBiometricAvailable()) {
        val clean = finishActiveWithCancel(operation)
        resolve(
          invoke,
          if (clean) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
          backing,
          if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
        )
        return
      }
      wrapper = nativeCopyWrapperForUnlock(
        context.operationId,
        context.keySlotId,
        context.vaultBindingId,
      )
      if (wrapper == null) {
        finishAfterNativeTerminal(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      if (wrapper.size != JNI_WRAPPER_BYTES) {
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      iv = wrapper.copyOfRange(0, GCM_IV_BYTES)
      operation.ciphertext = wrapper.copyOfRange(GCM_IV_BYTES, JNI_WRAPPER_BYTES)
      val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
      cipher.init(
        Cipher.DECRYPT_MODE,
        aliasKey.key,
        GCMParameterSpec(GCM_TAG_BITS, iv),
      )
      authenticate(
        operation,
        cipher,
        "Unlock local vault",
        onSuccess = { authenticatedCipher ->
          completeUnlock(invoke, operation, authenticatedCipher, backing)
        },
        onError = { cancelled ->
          val clean = finishActiveWithCancel(operation)
          resolve(
            invoke,
            if (!clean) STATUS_RECOVERY_REQUIRED else if (cancelled) STATUS_CANCELLED else STATUS_UNAVAILABLE,
            backing,
            if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
          )
        },
      )
    } catch (_: Exception) {
      finishActiveWithCancel(operation, forceRecovery = true)
      resolve(invoke, STATUS_RECOVERY_REQUIRED, BACKING_UNKNOWN, ERROR_RECOVERY_REQUIRED)
    } finally {
      wrapper?.fill(0)
      iv?.fill(0)
    }
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun completeWrap(
    invoke: Invoke,
    operation: ActiveOperation,
    cipher: Cipher,
    backing: String,
  ) {
    var scratch: ByteBuffer? = null
    var scratchRelinquished = false
    var ciphertext: ByteArray? = null
    var iv: ByteArray? = null
    try {
      if (!isExactActive(operation)) {
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      scratch = nativeAcquireCredentialScratch(
        operation.context.operationId,
        operation.context.keySlotId,
        operation.context.vaultBindingId,
        SCRATCH_MODE_WRAP,
      )
      if (scratch == null) {
        scratchRelinquished = true
        finishAfterNativeTerminal(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      if (!isExactScratch(scratch)) {
        scratchRelinquished = true
        scratch = null
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      val directScratch = scratch
      directScratch.clear()
      directScratch.limit(CREDENTIAL_BYTES)
      ciphertext = ByteArray(WRAPPED_CREDENTIAL_BYTES)
      val output = ByteBuffer.wrap(ciphertext)
      val aad = buildAad(operation.context)
      try {
        cipher.updateAAD(aad)
      } finally {
        aad.fill(0)
      }
      val written = cipher.doFinal(directScratch, output)
      iv = cipher.iv?.copyOf()
      if (written != WRAPPED_CREDENTIAL_BYTES || output.position() != WRAPPED_CREDENTIAL_BYTES || iv == null || iv.size != GCM_IV_BYTES) {
        wipeDirectScratch(directScratch)
        scratchRelinquished = true
        scratch = null
        val clean = rollbackFailedWrap(operation)
        resolve(
          invoke,
          if (clean) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
          backing,
          if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
        )
        return
      }
      val wiped = wipeDirectScratch(directScratch)
      scratchRelinquished = true
      scratch = null
      if (!wiped) {
        val clean = rollbackFailedWrap(operation)
        resolve(
          invoke,
          if (clean) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
          backing,
          if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
        )
        return
      }
      if (!nativeAcceptWrappedCredential(
          operation.context.operationId,
          operation.context.keySlotId,
          operation.context.vaultBindingId,
          iv,
          ciphertext,
        )) {
        finishAfterNativeTerminal(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      if (!retainProvisioningContext(operation)) {
        finishAfterNativeTerminal(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      resolve(invoke, STATUS_WRAPPED, backing, null)
    } catch (_: Exception) {
      if (!scratchRelinquished) {
        scratch?.let(::wipeDirectScratch)
        scratchRelinquished = true
        scratch = null
      }
      val clean = rollbackFailedWrap(operation)
      resolve(
        invoke,
        if (clean) STATUS_UNAVAILABLE else STATUS_RECOVERY_REQUIRED,
        backing,
        if (clean) ERROR_UNAVAILABLE else ERROR_RECOVERY_REQUIRED,
      )
    } finally {
      if (!scratchRelinquished) {
        scratch?.let(::wipeDirectScratch)
      }
      ciphertext?.fill(0)
      iv?.fill(0)
    }
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun completeUnlock(
    invoke: Invoke,
    operation: ActiveOperation,
    cipher: Cipher,
    backing: String,
  ) {
    var scratch: ByteBuffer? = null
    var scratchRelinquished = false
    try {
      val ciphertext = operation.ciphertext
      if (!isExactActive(operation) || ciphertext == null || ciphertext.size != WRAPPED_CREDENTIAL_BYTES) {
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      scratch = nativeAcquireCredentialScratch(
        operation.context.operationId,
        operation.context.keySlotId,
        operation.context.vaultBindingId,
        SCRATCH_MODE_UNLOCK,
      )
      if (scratch == null) {
        scratchRelinquished = true
        finishAfterNativeTerminal(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      if (!isExactScratch(scratch)) {
        scratchRelinquished = true
        scratch = null
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      val directScratch = scratch
      directScratch.clear()
      directScratch.limit(CREDENTIAL_BYTES)
      val input = ByteBuffer.wrap(ciphertext)
      val aad = buildAad(operation.context)
      try {
        cipher.updateAAD(aad)
      } finally {
        aad.fill(0)
      }
      val written = cipher.doFinal(input, directScratch)
      if (written != CREDENTIAL_BYTES || directScratch.position() != CREDENTIAL_BYTES) {
        wipeDirectScratch(directScratch)
        scratchRelinquished = true
        scratch = null
        finishActiveWithCancel(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      // Rust consumes and wipes this exact native allocation. The Kotlin view
      // becomes invalid to us before crossing the terminal JNI boundary.
      scratchRelinquished = true
      scratch = null
      if (!nativeAcceptUnlockedCredential(
          operation.context.operationId,
          operation.context.keySlotId,
          operation.context.vaultBindingId,
          written,
        )) {
        finishAfterNativeTerminal(operation, forceRecovery = true)
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
        return
      }
      if (finishAfterNativeTerminal(operation, forceRecovery = false)) {
        resolve(invoke, STATUS_UNLOCKED, backing, null)
      } else {
        resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
      }
    } catch (_: Exception) {
      if (!scratchRelinquished) {
        scratch?.let(::wipeDirectScratch)
        scratchRelinquished = true
        scratch = null
        finishActiveWithCancel(operation, forceRecovery = true)
      } else {
        finishAfterNativeTerminal(operation, forceRecovery = true)
      }
      resolve(invoke, STATUS_RECOVERY_REQUIRED, backing, ERROR_RECOVERY_REQUIRED)
    } finally {
      if (!scratchRelinquished) {
        scratch?.let(::wipeDirectScratch)
      }
    }
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun authenticate(
    operation: ActiveOperation,
    cipher: Cipher,
    title: String,
    onSuccess: (Cipher) -> Unit,
    onError: (Boolean) -> Unit,
  ) {
    val fragmentActivity = activity as? FragmentActivity
      ?: throw IllegalStateException("Tauri activity is not biometric-capable")
    val executor = ContextCompat.getMainExecutor(activity)
    val terminal = AtomicBoolean(false)
    val prompt = BiometricPrompt(
      fragmentActivity,
      executor,
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val authenticated = result.cryptoObject?.cipher
          if (terminal.compareAndSet(false, true)) {
            if (authenticated == null || !isExactActive(operation)) {
              onError(false)
            } else {
              onSuccess(authenticated)
            }
          }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          if (terminal.compareAndSet(false, true)) {
            onError(
              errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                errorCode == BiometricPrompt.ERROR_CANCELED,
            )
          }
        }
      },
    )
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
      .setTitle(title)
      .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
      .setConfirmationRequired(true)
      .setNegativeButtonText("Cancel")
      .build()
    activity.runOnUiThread {
      try {
        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
      } catch (_: Exception) {
        if (terminal.compareAndSet(false, true)) onError(false)
      }
    }
  }

  private fun reserveOperation(
    context: CredentialContext,
    kind: OperationKind,
  ): ActiveOperation? = synchronized(stateLock) {
    if (recoveryRequired || activeOperation != null || pendingProvisioning != null || pendingActionInProgress) {
      null
    } else {
      ActiveOperation(context, kind).also { activeOperation = it }
    }
  }

  private fun releaseUnreservedNativeOperation(context: CredentialContext): Boolean {
    val isDuplicateActive = synchronized(stateLock) {
      activeOperation?.context?.matches(context) == true
    }
    if (isDuplicateActive) return true
    val cancelled = cancelNative(context)
    if (!cancelled) latchRecovery()
    return cancelled
  }

  private fun claimPendingAction(context: CredentialContext): CredentialContext? =
    synchronized(stateLock) {
      val pending = pendingProvisioning
      if (
        recoveryRequired ||
        activeOperation != null ||
        pendingActionInProgress ||
        pending == null ||
        !pending.matches(context)
      ) {
        null
      } else {
        pendingActionInProgress = true
        pending
      }
    }

  private fun markAliasCreationAttempted(operation: ActiveOperation): Boolean =
    synchronized(stateLock) {
      if (activeOperation === operation && !recoveryRequired && !operation.aliasCreationAttempted) {
        operation.aliasCreationAttempted = true
        true
      } else {
        false
      }
    }

  private fun markAliasCreated(operation: ActiveOperation): Boolean =
    synchronized(stateLock) {
      if (activeOperation === operation && !recoveryRequired && operation.aliasCreationAttempted) {
        operation.aliasCreated = true
        true
      } else {
        false
      }
    }

  private fun failPendingAction() {
    synchronized(stateLock) {
      pendingActionInProgress = false
      recoveryRequired = true
    }
  }

  private fun retainProvisioningContext(operation: ActiveOperation): Boolean =
    synchronized(stateLock) {
      if (activeOperation !== operation || operation.kind != OperationKind.WRAP || !operation.aliasCreated || pendingProvisioning != null || recoveryRequired) {
        false
      } else {
        activeOperation = null
        pendingProvisioning = operation.context
        clearPublicOperationBytes(operation)
        true
      }
    }

  private fun finishActiveWithCancel(
    operation: ActiveOperation,
    forceRecovery: Boolean = false,
    requireEmptyInventory: Boolean = false,
  ): Boolean {
    val state = synchronized(stateLock) {
      (activeOperation === operation) to recoveryRequired
    }
    if (!state.first) {
      latchRecovery()
      clearOperation(operation)
      return false
    }
    val cancelled = cancelNative(operation.context)
    val inventoryClean = if (requireEmptyInventory) {
      try {
        reservedAliases(loadKeyStore()).isEmpty()
      } catch (_: Exception) {
        false
      }
    } else {
      true
    }
    val exact = synchronized(stateLock) {
      if (activeOperation === operation) {
        activeOperation = null
        true
      } else {
        false
      }
    }
    val clean = exact && cancelled && inventoryClean && !forceRecovery && !state.second
    if (!clean) latchRecovery()
    clearOperation(operation)
    return clean
  }

  private fun rollbackFailedWrap(operation: ActiveOperation): Boolean {
    val state = synchronized(stateLock) {
      Triple(
        activeOperation === operation,
        operation.kind == OperationKind.WRAP,
        recoveryRequired,
      )
    }
    if (!state.first || !state.second) {
      latchRecovery()
      clearOperation(operation)
      return false
    }

    // The exact Rust operation must be cancelled before Kotlin is authorised
    // to erase the alias created by that same operation.
    val cancelled = cancelNative(operation.context)
    val inventoryClean = if (cancelled && !state.third) {
      verifyOrDeleteFailedWrapAlias(operation)
    } else {
      false
    }
    val exact = synchronized(stateLock) {
      if (activeOperation === operation) {
        activeOperation = null
        true
      } else {
        false
      }
    }
    val clean = exact && cancelled && inventoryClean
    if (!clean) latchRecovery()
    clearOperation(operation)
    return clean
  }

  private fun finishAfterNativeTerminal(
    operation: ActiveOperation,
    forceRecovery: Boolean,
  ): Boolean {
    val result = synchronized(stateLock) {
      if (activeOperation === operation) {
        activeOperation = null
        true to recoveryRequired
      } else {
        false to recoveryRequired
      }
    }
    val clean = result.first && !result.second && !forceRecovery
    if (!clean) latchRecovery()
    clearOperation(operation)
    return clean
  }

  private fun clearPublicOperationBytes(operation: ActiveOperation) {
    operation.ciphertext?.fill(0)
    operation.ciphertext = null
  }

  private fun clearOperation(operation: ActiveOperation) {
    clearPublicOperationBytes(operation)
    operation.context.clear()
  }

  private fun isExactActive(operation: ActiveOperation): Boolean =
    synchronized(stateLock) { activeOperation === operation && !recoveryRequired }

  private fun latchRecovery() {
    synchronized(stateLock) { recoveryRequired = true }
  }

  private fun isRecoveryRequired(): Boolean = synchronized(stateLock) { recoveryRequired }

  private fun cancelNative(context: CredentialContext): Boolean =
    try {
      nativeCancelCredentialOperation(
        context.operationId,
        context.keySlotId,
        context.vaultBindingId,
      )
    } catch (_: Exception) {
      false
    }

  private fun supportSnapshot(context: CredentialContext): SupportSnapshot =
    synchronized(stateLock) {
      val active = activeOperation
      val pending = pendingProvisioning
      val occupiedContext = active?.context ?: pending
      val mismatch = occupiedContext != null && !occupiedContext.matches(context)
      SupportSnapshot(
        recovery = recoveryRequired,
        contextMismatch = mismatch,
        provisioning = occupiedContext != null && !mismatch,
        wrapBeforeAlias =
          active?.kind == OperationKind.WRAP && !active.aliasCreationAttempted && !mismatch,
        wrapMayHaveAlias =
          active?.kind == OperationKind.WRAP && active.aliasCreationAttempted && !mismatch,
      )
    }

  private fun verifyOrDeleteFailedWrapAlias(operation: ActiveOperation): Boolean {
    return try {
      val keyStore = loadKeyStore()
      val aliases = reservedAliases(keyStore)
      if (!operation.aliasCreationAttempted) {
        return aliases.isEmpty()
      }
      if (aliases.isEmpty()) return true

      val alias = aliasFor(operation.context)
      if (aliases != listOf(alias) || !keyStore.containsAlias(alias)) return false
      keyStore.deleteEntry(alias)
      reservedAliases(loadKeyStore()).isEmpty()
    } catch (_: Exception) {
      false
    }
  }

  private fun isExactScratch(buffer: ByteBuffer?): Boolean =
    buffer != null &&
      buffer.isDirect &&
      !buffer.isReadOnly &&
      buffer.capacity() == CREDENTIAL_BYTES

  private fun wipeDirectScratch(buffer: ByteBuffer): Boolean {
    if (!isExactScratch(buffer)) return false
    return try {
      for (index in 0 until CREDENTIAL_BYTES) buffer.put(index, 0.toByte())
      true
    } catch (_: Exception) {
      false
    }
  }

  private fun parseContext(
    invoke: Invoke,
    expectedMode: String,
    allowEmpty: Boolean,
  ): CredentialContext? {
    return try {
      val json = invoke.getArgs()
      val keys = mutableSetOf<String>()
      val iterator = json.keys()
      while (iterator.hasNext()) keys.add(iterator.next())
      if (keys != PAYLOAD_FIELDS) return null
      val rawOperationId = json.opt("operationId")
      if (rawOperationId !is Int && rawOperationId !is Long) return null
      val operationId = (rawOperationId as Number).toLong()
      val keySlotHex = json.opt("keySlotIdHex") as? String ?: return null
      val bindingHex = json.opt("vaultBindingIdHex") as? String ?: return null
      val mode = json.opt("mode") as? String ?: return null
      if (mode != expectedMode) return null
      val keySlotId = decodeLowerHex(keySlotHex, KEY_SLOT_ID_BYTES) ?: return null
      val vaultBindingId = decodeLowerHex(bindingHex, VAULT_BINDING_ID_BYTES) ?: run {
        keySlotId.fill(0)
        return null
      }
      val empty = operationId == 0L && keySlotId.all { it == 0.toByte() } && vaultBindingId.all { it == 0.toByte() }
      val nonEmpty = operationId in 1..MAX_SAFE_OPERATION_ID
      if ((allowEmpty && !empty && !nonEmpty) || (!allowEmpty && !nonEmpty)) {
        keySlotId.fill(0)
        vaultBindingId.fill(0)
        return null
      }
      CredentialContext(operationId, keySlotId, vaultBindingId)
    } catch (_: Exception) {
      null
    }
  }

  private fun decodeLowerHex(value: String, byteLength: Int): ByteArray? {
    if (value.length != byteLength * 2) return null
    val output = ByteArray(byteLength)
    for (index in output.indices) {
      val high = lowerHexNibble(value[index * 2]) ?: run {
        output.fill(0)
        return null
      }
      val low = lowerHexNibble(value[index * 2 + 1]) ?: run {
        output.fill(0)
        return null
      }
      output[index] = ((high shl 4) or low).toByte()
    }
    return output
  }

  private fun lowerHexNibble(character: Char): Int? = when (character) {
    in '0'..'9' -> character.code - '0'.code
    in 'a'..'f' -> character.code - 'a'.code + 10
    else -> null
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun strongBiometricAvailable(): Boolean =
    BiometricManager.from(activity).canAuthenticate(
      BiometricManager.Authenticators.BIOMETRIC_STRONG,
    ) == BiometricManager.BIOMETRIC_SUCCESS

  private fun loadKeyStore(): KeyStore =
    KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

  private fun reservedAliases(keyStore: KeyStore): List<String> =
    keyStore.aliases().toList().filter { it.startsWith(ALIAS_PREFIX) }.sorted()

  private fun aliasFor(context: CredentialContext): String =
    ALIAS_PREFIX + lowerHex(context.keySlotId)

  private fun lowerHex(bytes: ByteArray): String {
    val output = StringBuilder(bytes.size * 2)
    for (byte in bytes) {
      val value = byte.toInt() and 0xff
      output.append(HEX[value ushr 4])
      output.append(HEX[value and 0x0f])
    }
    return output.toString()
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun generateWrappingKey(alias: String) {
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    generator.init(
      KeyGenParameterSpec.Builder(
        alias,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
      )
        .setKeySize(256)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setRandomizedEncryptionRequired(true)
        .setUserAuthenticationRequired(true)
        .setUserAuthenticationParameters(
          0,
          KeyProperties.AUTH_BIOMETRIC_STRONG,
        )
        .setInvalidatedByBiometricEnrollment(true)
        .build(),
    )
    generator.generateKey()
  }

  @RequiresApi(Build.VERSION_CODES.R)
  private fun validatedAliasKey(keyStore: KeyStore, alias: String): AliasKey? {
    return try {
      if (!keyStore.containsAlias(alias)) return null
      val key = keyStore.getKey(alias, null) as? SecretKey ?: return null
      if (key.algorithm != KeyProperties.KEY_ALGORITHM_AES) return null
      val factory = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
      val info = factory.getKeySpec(key, KeyInfo::class.java) as? KeyInfo ?: return null
      val exactPurposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
      val fixedPolicy =
        info.getKeystoreAlias() == alias &&
          info.getOrigin() == KeyProperties.ORIGIN_GENERATED &&
          info.getKeySize() == 256 &&
          info.getPurposes() == exactPurposes &&
          exactSingleValue(info.getBlockModes(), KeyProperties.BLOCK_MODE_GCM) &&
          exactSingleValue(
            info.getEncryptionPaddings(),
            KeyProperties.ENCRYPTION_PADDING_NONE,
          ) &&
          info.getSignaturePaddings().isEmpty() &&
          info.isUserAuthenticationRequired() &&
          info.getUserAuthenticationType() == KeyProperties.AUTH_BIOMETRIC_STRONG &&
          info.getUserAuthenticationValidityDurationSeconds() <= 0 &&
          info.isInvalidatedByBiometricEnrollment() &&
          !info.isUserAuthenticationValidWhileOnBody() &&
          !info.isTrustedUserPresenceRequired() &&
          !info.isUserConfirmationRequired() &&
          info.getKeyValidityStart() == null &&
          info.getKeyValidityForOriginationEnd() == null &&
          info.getKeyValidityForConsumptionEnd() == null
      if (fixedPolicy) AliasKey(key, info) else null
    } catch (_: Exception) {
      null
    }
  }

  private fun exactSingleValue(values: Array<String>, expected: String): Boolean =
    values.size == 1 && values[0] == expected

  private fun backingForKeyInfo(info: KeyInfo): String {
    val hardware = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
        info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_STRONGBOX
    } else {
      @Suppress("DEPRECATION")
      info.isInsideSecureHardware()
    }
    return if (hardware) BACKING_HARDWARE else BACKING_SOFTWARE
  }

  private fun buildAad(context: CredentialContext): ByteArray {
    val domain = AAD_DOMAIN.toByteArray(StandardCharsets.UTF_8)
    val schema = AAD_SCHEMA.toByteArray(StandardCharsets.UTF_8)
    return try {
      ByteArray(domain.size + schema.size + KEY_SLOT_ID_BYTES + VAULT_BINDING_ID_BYTES).also {
        var offset = 0
        domain.copyInto(it, offset)
        offset += domain.size
        schema.copyInto(it, offset)
        offset += schema.size
        context.keySlotId.copyInto(it, offset)
        offset += KEY_SLOT_ID_BYTES
        context.vaultBindingId.copyInto(it, offset)
      }
    } finally {
      domain.fill(0)
      schema.fill(0)
    }
  }

  private fun deleteExactOnlyAlias(context: CredentialContext): Boolean {
    return try {
      val alias = aliasFor(context)
      val keyStore = loadKeyStore()
      if (reservedAliases(keyStore) != listOf(alias) || !keyStore.containsAlias(alias)) {
        return false
      }
      keyStore.deleteEntry(alias)
      reservedAliases(loadKeyStore()).isEmpty()
    } catch (_: Exception) {
      false
    }
  }

  private fun resolve(
    invoke: Invoke,
    status: String,
    backing: String,
    errorCode: String?,
  ) {
    val response = JSObject()
    response.put("status", status)
    response.put("backing", backing)
    if (errorCode == null) {
      response.put("errorCode", JSONObject.NULL)
    } else {
      response.put("errorCode", errorCode)
    }
    invoke.resolve(response)
  }

  private class CredentialContext(
    val operationId: Long,
    val keySlotId: ByteArray,
    val vaultBindingId: ByteArray,
  ) {
    fun matches(other: CredentialContext): Boolean =
      operationId == other.operationId &&
        keySlotId.contentEquals(other.keySlotId) &&
        vaultBindingId.contentEquals(other.vaultBindingId)

    fun isEmptySentinel(): Boolean =
      operationId == 0L &&
        keySlotId.all { it == 0.toByte() } &&
        vaultBindingId.all { it == 0.toByte() }

    fun clear() {
      keySlotId.fill(0)
      vaultBindingId.fill(0)
    }
  }

  private class ActiveOperation(
    val context: CredentialContext,
    val kind: OperationKind,
    var aliasCreationAttempted: Boolean = false,
    var aliasCreated: Boolean = false,
    var ciphertext: ByteArray? = null,
  )

  private class AliasKey(
    val key: SecretKey,
    val keyInfo: KeyInfo,
  )

  private class SupportSnapshot(
    val recovery: Boolean,
    val contextMismatch: Boolean,
    val provisioning: Boolean,
    val wrapBeforeAlias: Boolean,
    val wrapMayHaveAlias: Boolean,
  )

  private enum class OperationKind { WRAP, UNLOCK }

  private companion object {
    const val MODE_INSPECT = "inspect_support"
    const val MODE_WRAP = "wrap"
    const val MODE_UNLOCK = "unlock"
    const val MODE_ACKNOWLEDGE = "acknowledge_provisioning_commit"
    const val MODE_ROLLBACK = "rollback_provisioning_alias"

    const val STATUS_AVAILABLE = "available"
    const val STATUS_UNAVAILABLE = "unavailable"
    const val STATUS_PROVISIONING = "provisioning"
    const val STATUS_WRAPPED = "wrapped"
    const val STATUS_UNLOCKED = "unlocked"
    const val STATUS_CANCELLED = "cancelled"
    const val STATUS_REJECTED = "rejected"
    const val STATUS_RECOVERY_REQUIRED = "recovery_required"
    const val STATUS_PROVISIONING_COMMITTED = "provisioning_committed"
    const val STATUS_PROVISIONING_ROLLED_BACK = "provisioning_rolled_back"

    const val BACKING_HARDWARE = "hardware"
    const val BACKING_SOFTWARE = "software_or_emulator"
    const val BACKING_UNKNOWN = "unknown"
    const val BACKING_NOT_APPLICABLE = "not_applicable"

    const val ERROR_UNAVAILABLE = "mobile_custody_unavailable"
    const val ERROR_RECOVERY_REQUIRED = "mobile_custody_recovery_required"
    const val ERROR_REJECTED = "mobile_custody_operation_rejected"
    const val ERROR_BUSY = "mobile_custody_operation_busy"

    const val ANDROID_KEYSTORE = "AndroidKeyStore"
    const val ALIAS_PREFIX = "ion.android.vault-credential.v1."
    const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    const val AAD_DOMAIN = "ion:android-vault-credential:aad:v0.1\u0000"
    const val AAD_SCHEMA = "ion-client-android-root-free-custody/1\u0000"
    const val CREDENTIAL_BYTES = 32
    const val SCRATCH_MODE_WRAP = 1
    const val SCRATCH_MODE_UNLOCK = 2
    const val KEY_SLOT_ID_BYTES = 16
    const val VAULT_BINDING_ID_BYTES = 32
    const val GCM_IV_BYTES = 12
    const val GCM_TAG_BITS = 128
    const val WRAPPED_CREDENTIAL_BYTES = 48
    const val JNI_WRAPPER_BYTES = 60
    const val MAX_SAFE_OPERATION_ID = 9_007_199_254_740_991L
    val PAYLOAD_FIELDS = setOf("operationId", "keySlotIdHex", "vaultBindingIdHex", "mode")
    val HEX = "0123456789abcdef".toCharArray()
  }
}
