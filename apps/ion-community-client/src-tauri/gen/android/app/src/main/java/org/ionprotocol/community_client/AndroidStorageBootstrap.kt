package org.ionprotocol.community_client

import android.app.Activity

/**
 * Starts the Rust-owned no-backup storage boundary without exposing its path
 * through a Tauri command, JSON payload, or log.
 */
internal object AndroidStorageBootstrap {
  private external fun initializeNoBackupRoot(activity: Activity): Boolean

  fun initialize(activity: Activity): Boolean = try {
    initializeNoBackupRoot(activity)
  } catch (_: LinkageError) {
    false
  }
}
