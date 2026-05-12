package com.example.securityscanner

import android.content.pm.PackageManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class AppScanner(private val packageManager: PackageManager) {

    private val riskAnalyzer = RiskAnalyzer()

    // System packages jo skip karne hain
    private val skipPackages = setOf(
        "com.android.settings",
        "com.android.systemui",
        "com.example.securityscanner" // apna hi app
    )

    suspend fun scanAllApps(
        onProgress: (Int, Int) -> Unit
    ): List<AppRiskInfo> = withContext(Dispatchers.IO) {

        val packages = packageManager.getInstalledPackages(
            PackageManager.GET_PERMISSIONS or
                    PackageManager.GET_META_DATA
        )

        val results = mutableListOf<AppRiskInfo>()
        val userApps = packages.filter {
            !skipPackages.contains(it.packageName) &&
                    it.applicationInfo.packageName.isNotEmpty()
        }

        userApps.forEachIndexed { index, packageInfo ->
            try {
                val riskInfo = riskAnalyzer.analyzeApp(packageInfo, packageManager)
                if (riskInfo.riskLevel == RiskLevel.HIGH || riskInfo.riskLevel == RiskLevel.MEDIUM) {
                    results.add(riskInfo)
                }
            } catch (e: Exception) {
                e.printStackTrace()
            }
            withContext(Dispatchers.Main) {
                onProgress(index + 1, userApps.size)
            }
        }

        // HIGH risk pehle dikhao
        results.sortByDescending { it.riskScore }
        results
    }
}