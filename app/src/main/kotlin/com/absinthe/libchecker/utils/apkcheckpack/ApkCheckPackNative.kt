package com.absinthe.libchecker.utils.apkcheckpack

object ApkCheckPackNative {
  init {
    System.loadLibrary("apkcheckpack")
  }

  external fun scan(
    apkPath: String,
    packRulesJson: String,
    sdkRulesJson: String,
    maxEntryBytes: Long,
    scanHardcoded: Boolean
  ): String
}
