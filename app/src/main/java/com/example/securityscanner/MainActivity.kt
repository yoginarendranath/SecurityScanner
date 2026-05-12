package com.example.securityscanner

import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.example.securityscanner.adapter.AppListAdapter
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var btnScan: Button
    private lateinit var progressBar: ProgressBar
    private lateinit var tvProgress: TextView
    private lateinit var tvSummary: TextView
    private lateinit var recyclerView: RecyclerView
    private lateinit var adapter: AppListAdapter
    private lateinit var layoutEmpty: LinearLayout

    private var pendingRemoveApp: AppRiskInfo? = null

    private val uninstallLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        pendingRemoveApp?.let { app ->
            try {
                packageManager.getPackageInfo(app.packageName, 0)
                Toast.makeText(this, "${app.appName} was not removed", Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                adapter.removeApp(app.packageName)
                Toast.makeText(this, "${app.appName} removed successfully!", Toast.LENGTH_SHORT).show()
            }
            pendingRemoveApp = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        btnScan = findViewById(R.id.btnScan)
        progressBar = findViewById(R.id.progressBar)
        tvProgress = findViewById(R.id.tvProgress)
        tvSummary = findViewById(R.id.tvSummary)
        recyclerView = findViewById(R.id.recyclerView)
        layoutEmpty = findViewById(R.id.layoutEmpty)

        adapter = AppListAdapter { app -> showRemoveConfirmDialog(app) }
        recyclerView.layoutManager = LinearLayoutManager(this)
        recyclerView.adapter = adapter

        btnScan.setOnClickListener { startScan() }
    }

    private fun startScan() {
        btnScan.isEnabled = false
        progressBar.visibility = View.VISIBLE
        tvProgress.visibility = View.VISIBLE
        tvProgress.text = "Starting scan..."
        recyclerView.visibility = View.GONE
        layoutEmpty.visibility = View.GONE
        tvSummary.visibility = View.GONE

        val scanner = AppScanner(packageManager)

        lifecycleScope.launch {
            try {
                val results = scanner.scanAllApps { scanned, total ->
                    progressBar.max = total
                    progressBar.progress = scanned
                    tvProgress.text = "Scanning: $scanned / $total apps"
                }

                progressBar.visibility = View.GONE
                tvProgress.visibility = View.GONE
                btnScan.isEnabled = true

                if (results.isEmpty()) {
                    layoutEmpty.visibility = View.VISIBLE
                } else {
                    val highCount = results.count { it.riskLevel == RiskLevel.HIGH }
                    val medCount = results.count { it.riskLevel == RiskLevel.MEDIUM }
                    tvSummary.visibility = View.VISIBLE
                    tvSummary.text = "Scan Complete!\nHigh Risk: $highCount apps\nMedium Risk: $medCount apps"
                    adapter.submitList(results)
                    recyclerView.visibility = View.VISIBLE
                }
            } catch (e: Exception) {
                progressBar.visibility = View.GONE
                tvProgress.visibility = View.GONE
                btnScan.isEnabled = true
                Toast.makeText(this@MainActivity, "Error: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun showRemoveConfirmDialog(app: AppRiskInfo) {
        AlertDialog.Builder(this)
            .setTitle("Remove App?")
            .setMessage("Do you want to remove '${app.appName}'?\nRisk Score: ${app.riskScore}/100")
            .setPositiveButton("Yes, Remove") { _, _ -> removeApp(app) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun removeApp(app: AppRiskInfo) {
        pendingRemoveApp = app
        val intent = Intent(Intent.ACTION_DELETE).apply {
            data = Uri.parse("package:${app.packageName}")
        }
        uninstallLauncher.launch(intent)
    }
}