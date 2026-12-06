package org.ionprotocol.community_client

import android.app.Activity
import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import androidx.activity.result.ActivityResult
import androidx.appcompat.app.AppCompatActivity
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

/**
 * Fixed system-document boundary for Rust-owned Android pairing and public
 * provider-manifest selection.
 *
 * A URI exists only in the picker callback and one worker closure. It is never
 * returned, logged, persisted, placed in saved state, or serialized through
 * Tauri. JNI sees only a Rust-minted token and one borrowed descriptor.
 */
@TauriPlugin
class PairingDocumentPlugin(private val activity: Activity) : Plugin(activity) {
  private external fun nativeConsumeContinuityDescriptor(
    token: Long,
    borrowedFd: Int,
  ): Int

  private external fun nativeConsumeResponseDescriptor(
    token: Long,
    borrowedFd: Int,
  ): Int

  private external fun nativeConsumeProviderManifestDescriptor(
    token: Long,
    borrowedFd: Int,
  ): Int

  private external fun nativeWriteRequestDescriptor(
    token: Long,
    borrowedFd: Int,
  ): Int

  private external fun nativeCompareRequestDescriptor(
    token: Long,
    borrowedFd: Int,
  ): Int

  private external fun nativeCancelDocumentOperation(token: Long): Boolean

  private val stateLock = Any()
  private val mainHandler = Handler(Looper.getMainLooper())
  private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { task ->
    Thread(task, "ion-pairing-document-io").apply { isDaemon = true }
  }
  private var activeOperation: ActiveOperation? = null

  @Command
  fun pickContinuity(invoke: Invoke) {
    launch(invoke, OperationKind.CONTINUITY)
  }

  @Command
  fun pickResponse(invoke: Invoke) {
    launch(invoke, OperationKind.RESPONSE)
  }

  @Command
  fun pickProviderManifest(invoke: Invoke) {
    launch(invoke, OperationKind.PROVIDER_MANIFEST)
  }

  @Command
  fun exportRequest(invoke: Invoke) {
    launch(invoke, OperationKind.EXPORT)
  }

  @ActivityCallback
  fun continuityPickerResult(invoke: Invoke, result: ActivityResult) {
    acceptPickerResult(invoke, result, OperationKind.CONTINUITY)
  }

  @ActivityCallback
  fun responsePickerResult(invoke: Invoke, result: ActivityResult) {
    acceptPickerResult(invoke, result, OperationKind.RESPONSE)
  }

  @ActivityCallback
  fun providerManifestPickerResult(invoke: Invoke, result: ActivityResult) {
    acceptPickerResult(invoke, result, OperationKind.PROVIDER_MANIFEST)
  }

  @ActivityCallback
  fun exportPickerResult(invoke: Invoke, result: ActivityResult) {
    acceptPickerResult(invoke, result, OperationKind.EXPORT)
  }

  override fun onDestroy(activity: AppCompatActivity) {
    val operation = synchronized(stateLock) {
      activeOperation?.also { activeOperation = null }
    }
    if (operation != null && operation.terminal.compareAndSet(false, true)) {
      operation.cancellationSignal.cancel()
      val cancelled = cancelNative(operation.token)
      resolve(
        operation.invoke,
        if (cancelled) STATUS_CANCELLED else STATUS_REJECTED,
        if (cancelled) ERROR_UNAVAILABLE else ERROR_REJECTED,
      )
    }
    super.onDestroy(activity)
  }

  private fun launch(invoke: Invoke, kind: OperationKind) {
    val token = parseOperationId(invoke)
    if (token == null) {
      resolve(invoke, STATUS_REJECTED, ERROR_REJECTED)
      return
    }
    activity.runOnUiThread {
      launchOnMain(invoke, token, kind)
    }
  }

  private fun launchOnMain(invoke: Invoke, token: Long, kind: OperationKind) {
    if (activity.isFinishing || activity.isDestroyed) {
      cancelAndResolve(invoke, token, STATUS_REJECTED, ERROR_REJECTED)
      return
    }
    val operation = ActiveOperation(token, kind, invoke)
    val reserved = synchronized(stateLock) {
      if (activeOperation == null) {
        activeOperation = operation
        true
      } else {
        false
      }
    }
    if (!reserved) {
      cancelAndResolve(invoke, token, STATUS_REJECTED, ERROR_REJECTED)
      return
    }

    val intent = when (kind) {
      OperationKind.CONTINUITY,
      OperationKind.RESPONSE,
      OperationKind.PROVIDER_MANIFEST,
      -> Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = JSON_MIME
        putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
      }
      OperationKind.EXPORT -> Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = JSON_MIME
        putExtra(Intent.EXTRA_TITLE, REQUEST_FILE_NAME)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
      }
    }

    try {
      startActivityForResult(invoke, intent, kind.callbackName)
    } catch (_: Exception) {
      finishUnavailable(operation, rejected = true)
    }
  }

  private fun acceptPickerResult(
    invoke: Invoke,
    result: ActivityResult,
    kind: OperationKind,
  ) {
    val operation = synchronized(stateLock) {
      activeOperation?.takeIf {
        it.invoke === invoke && it.kind == kind && it.phase == OperationPhase.PICKER
      }
    }
    if (operation == null) {
      return
    }
    if (result.resultCode == Activity.RESULT_CANCELED) {
      finishUnavailable(operation, rejected = false)
      return
    }
    val resultIntent = result.data
    val uri = resultIntent?.data
    if (
      result.resultCode != Activity.RESULT_OK ||
      resultIntent?.clipData != null ||
      uri == null ||
      uri.scheme != ContentResolver.SCHEME_CONTENT
    ) {
      finishUnavailable(operation, rejected = true)
      return
    }
    val claimed = synchronized(stateLock) {
      if (activeOperation === operation && operation.phase == OperationPhase.PICKER) {
        operation.phase = OperationPhase.DESCRIPTOR_IO
        true
      } else {
        false
      }
    }
    if (!claimed) return

    try {
      ioExecutor.execute {
        val outcome = performDescriptorOperation(operation, uri)
        mainHandler.post { finishNative(operation, outcome) }
      }
    } catch (_: Exception) {
      finishUnavailable(operation, rejected = true)
    }
  }

  private fun performDescriptorOperation(operation: ActiveOperation, uri: Uri): Int {
    return try {
      when (operation.kind) {
        OperationKind.CONTINUITY -> withReadDescriptor(operation, uri) { descriptor ->
          nativeConsumeContinuityDescriptor(operation.token, descriptor)
        }
        OperationKind.RESPONSE -> withReadDescriptor(operation, uri) { descriptor ->
          nativeConsumeResponseDescriptor(operation.token, descriptor)
        }
        OperationKind.PROVIDER_MANIFEST -> withReadDescriptor(operation, uri) { descriptor ->
          nativeConsumeProviderManifestDescriptor(operation.token, descriptor)
        }
        OperationKind.EXPORT -> performExport(operation, uri)
      }
    } catch (_: LinkageError) {
      JNI_REJECTED
    } catch (_: Exception) {
      JNI_REJECTED
    }
  }

  private fun withReadDescriptor(
    operation: ActiveOperation,
    uri: Uri,
    consume: (Int) -> Int,
  ): Int {
    val descriptor = activity.contentResolver.openFileDescriptor(
      uri,
      "r",
      operation.cancellationSignal,
    ) ?: return JNI_REJECTED
    return descriptor.use { consume(it.fd) }
  }

  private fun performExport(operation: ActiveOperation, uri: Uri): Int {
    val writeDescriptor = activity.contentResolver.openFileDescriptor(
      uri,
      "wt",
      operation.cancellationSignal,
    ) ?: return JNI_REJECTED
    val writeOutcome = try {
      nativeWriteRequestDescriptor(operation.token, writeDescriptor.fd)
    } catch (_: LinkageError) {
      JNI_REJECTED
    } catch (_: Exception) {
      JNI_REJECTED
    }
    if (writeOutcome != JNI_WRITE_COMPLETE) {
      try {
        writeDescriptor.closeWithError(EXPORT_CLOSE_ERROR)
      } catch (_: Exception) {
        try {
          writeDescriptor.close()
        } catch (_: Exception) {
          // The bridge result remains failure/uncertain either way.
        }
      }
      return writeOutcome
    }
    try {
      writeDescriptor.close()
    } catch (_: Exception) {
      return JNI_REJECTED
    }

    val compareDescriptor = activity.contentResolver.openFileDescriptor(
      uri,
      "r",
      operation.cancellationSignal,
    ) ?: return JNI_REJECTED
    return compareDescriptor.use {
      nativeCompareRequestDescriptor(operation.token, it.fd)
    }
  }

  private fun finishNative(operation: ActiveOperation, outcome: Int) {
    if (outcome == JNI_TERMINAL_STORED) {
      finish(operation, STATUS_NATIVE_COMPLETED, null, cancel = false)
    } else {
      finish(operation, STATUS_REJECTED, ERROR_REJECTED, cancel = true)
    }
  }

  private fun finishUnavailable(operation: ActiveOperation, rejected: Boolean) {
    finish(
      operation,
      if (rejected) STATUS_REJECTED else STATUS_CANCELLED,
      if (rejected) ERROR_REJECTED else ERROR_UNAVAILABLE,
      cancel = true,
    )
  }

  private fun finish(
    operation: ActiveOperation,
    status: String,
    errorCode: String?,
    cancel: Boolean,
  ) {
    if (!operation.terminal.compareAndSet(false, true)) return
    operation.cancellationSignal.cancel()
    val exact = synchronized(stateLock) {
      if (activeOperation === operation) {
        activeOperation = null
        true
      } else {
        false
      }
    }
    if (cancel) cancelNative(operation.token)
    if (exact) {
      resolve(operation.invoke, status, errorCode)
    }
  }

  private fun cancelAndResolve(
    invoke: Invoke,
    token: Long,
    status: String,
    errorCode: String,
  ) {
    cancelNative(token)
    resolve(invoke, status, errorCode)
  }

  private fun cancelNative(token: Long): Boolean = try {
    nativeCancelDocumentOperation(token)
  } catch (_: LinkageError) {
    false
  } catch (_: Exception) {
    false
  }

  private fun parseOperationId(invoke: Invoke): Long? = try {
    val args = JSONObject(invoke.getRawArgs())
    if (args.length() != 1 || !args.has("operationId") || args.isNull("operationId")) {
      null
    } else {
      when (val value = args.get("operationId")) {
        is Int -> value.toLong().takeIf { it in 1..MAX_SAFE_OPERATION_ID }
        is Long -> value.takeIf { it in 1..MAX_SAFE_OPERATION_ID }
        else -> null
      }
    }
  } catch (_: Exception) {
    null
  }

  private fun resolve(invoke: Invoke, status: String, errorCode: String?) {
    val response = JSObject()
    response.put("status", status)
    response.put("errorCode", errorCode ?: JSONObject.NULL)
    invoke.resolve(response)
  }

  private class ActiveOperation(
    val token: Long,
    val kind: OperationKind,
    val invoke: Invoke,
    val cancellationSignal: CancellationSignal = CancellationSignal(),
    val terminal: AtomicBoolean = AtomicBoolean(false),
    var phase: OperationPhase = OperationPhase.PICKER,
  )

  private enum class OperationPhase {
    PICKER,
    DESCRIPTOR_IO,
  }

  private enum class OperationKind(val callbackName: String) {
    CONTINUITY("continuityPickerResult"),
    RESPONSE("responsePickerResult"),
    PROVIDER_MANIFEST("providerManifestPickerResult"),
    EXPORT("exportPickerResult"),
  }

  private companion object {
    const val MAX_SAFE_OPERATION_ID = 9_007_199_254_740_991L
    const val JSON_MIME = "application/json"
    const val REQUEST_FILE_NAME = "ion-device-pairing-request.json"
    const val EXPORT_CLOSE_ERROR = "Ion pairing request export did not complete"

    const val JNI_REJECTED = 0
    const val JNI_WRITE_COMPLETE = 1
    const val JNI_TERMINAL_STORED = 2

    const val STATUS_NATIVE_COMPLETED = "native_completed"
    const val STATUS_CANCELLED = "cancelled"
    const val STATUS_REJECTED = "rejected"
    const val ERROR_UNAVAILABLE = "mobile_document_unavailable"
    const val ERROR_REJECTED = "mobile_document_operation_rejected"
  }
}
