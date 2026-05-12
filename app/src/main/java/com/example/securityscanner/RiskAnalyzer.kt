package com.example.securityscanner

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build

data class AppRiskInfo(
    val packageName: String,
    val appName: String,
    val riskLevel: RiskLevel,
    val riskReasons: List<String>,
    val riskScore: Int,
    val icon: android.graphics.drawable.Drawable?
)

enum class RiskLevel {
    HIGH, MEDIUM, LOW
}

class RiskAnalyzer {

    private val highRiskPermissions = setOf(
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.INSTALL_PACKAGES",
        "android.permission.DELETE_PACKAGES",
        "android.permission.GET_ACCOUNTS",
        "android.permission.USE_BIOMETRIC",
        "android.permission.USE_FINGERPRINT"
    )

    private val safeSystemPackages = setOf(
        "com.android.settings",
        "com.android.systemui",
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.phone",
        "com.android.launcher3"
    )

    fun analyzeApp(packageInfo: PackageInfo, packageManager: PackageManager): AppRiskInfo {
        val riskReasons = mutableListOf<String>()
        var riskScore = 0

        val appName = try {
            packageManager.getApplicationLabel(packageInfo.applicationInfo).toString()
        } catch (e: Exception) {
            packageInfo.packageName
        }

        val icon = try {
            packageManager.getApplicationIcon(packageInfo.packageName)
        } catch (e: Exception) {
            null
        }

        val requestedPermissions = packageInfo.requestedPermissions ?: emptyArray()
        val dangerousPerms = requestedPermissions.filter { it in highRiskPermissions }

        if (dangerousPerms.size >= 5) {
            riskScore += 40
            riskReasons.add("⚠️ Requesting ${dangerousPerms.size} dangerous permissions")
        } else if (dangerousPerms.size >= 3) {
            riskScore += 25
            riskReasons.add("⚠️ ${dangerousPerms.size} sensitive permissions in use")
        } else if (dangerousPerms.isNotEmpty()) {
            riskScore += 10
        }

        val hasSmsPerms = requestedPermissions.any { it.contains("SMS") }
        val hasCallPerms = requestedPermissions.any { it.contains("CALL_LOG") }
        val hasCameraOrMic = requestedPermissions.any {
            it == "android.permission.CAMERA" || it == "android.permission.RECORD_AUDIO"
        }

        if (hasSmsPerms && hasCallPerms && hasCameraOrMic) {
            riskScore += 35
            riskReasons.add("🔴 SMS + Call + Camera/Mic - Spyware pattern detected!")
        }

        if (requestedPermissions.contains("android.permission.SYSTEM_ALERT_WINDOW")) {
            riskScore += 20
            riskReasons.add("🔴 Screen overlay permission - Tapjacking risk")
        }

        if (requestedPermissions.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")) {
            riskScore += 30
            riskReasons.add("🔴 Accessibility Service - Keylogger/RAT risk")
        }

        if (requestedPermissions.contains("android.permission.BIND_DEVICE_ADMIN")) {
            riskScore += 35
            riskReasons.add("🔴 Device Admin permission - Ransomware/Malware risk")
        }

        val installerPackage = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                packageManager.getInstallSourceInfo(packageInfo.packageName).installingPackageName
            } catch (e: Exception) { null }
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstallerPackageName(packageInfo.packageName)
        }

        val knownStores = setOf(
            "com.android.vending",
            "com.amazon.venezia",
            "com.sec.android.app.samsungapps"
        )

        if (installerPackage == null || installerPackage !in knownStores) {
            riskScore += 15
            riskReasons.add("⚠️ Not installed from Play Store (Unknown source)")
        }

        if (requestedPermissions.contains("android.permission.ACCESS_BACKGROUND_LOCATION")) {
            riskScore += 20
            riskReasons.add("🔴 Background location tracking - Privacy risk")
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            requestedPermissions.contains("android.permission.MANAGE_EXTERNAL_STORAGE")) {
            riskScore += 25
            riskReasons.add("🔴 Full storage access permission")
        }

        val targetSdk = packageInfo.applicationInfo.targetSdkVersion
        if (targetSdk < 28) {
            riskScore += 20
            riskReasons.add("⚠️ Old Android version targeted (SDK $targetSdk) - Vulnerable")
        } else if (targetSdk < 31) {
            riskScore += 10
            riskReasons.add("⚠️ SDK $targetSdk - Missing security updates")
        }

        val hasInternet = requestedPermissions.contains("android.permission.INTERNET")
        val hasSensitiveData = hasSmsPerms || hasCallPerms ||
                requestedPermissions.contains("android.permission.READ_CONTACTS")
        if (!hasInternet && hasSensitiveData) {
            riskScore += 10
            riskReasons.add("⚠️ Sensitive data access without internet (suspicious)")
        }

        val riskLevel = when {
            riskScore >= 50 -> RiskLevel.HIGH
            riskScore >= 25 -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        return AppRiskInfo(
            packageName = packageInfo.packageName,
            appName = appName,
            riskLevel = riskLevel,
            riskReasons = riskReasons,
            riskScore = riskScore,
            icon = icon
        )
    }
}