package com.example.securityscanner.adapter

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.*
import androidx.recyclerview.widget.RecyclerView
import com.example.securityscanner.AppRiskInfo
import com.example.securityscanner.RiskLevel
import com.example.securityscanner.R

class AppListAdapter(
    private val onRemoveClick: (AppRiskInfo) -> Unit
) : RecyclerView.Adapter<AppListAdapter.AppViewHolder>() {

    private val apps = mutableListOf<AppRiskInfo>()

    fun submitList(list: List<AppRiskInfo>) {
        apps.clear()
        apps.addAll(list)
        notifyDataSetChanged()
    }

    fun removeApp(packageName: String) {
        val index = apps.indexOfFirst { it.packageName == packageName }
        if (index >= 0) {
            apps.removeAt(index)
            notifyItemRemoved(index)
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): AppViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_app, parent, false)
        return AppViewHolder(view)
    }

    override fun onBindViewHolder(holder: AppViewHolder, position: Int) {
        holder.bind(apps[position])
    }

    override fun getItemCount() = apps.size

    inner class AppViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val imgIcon: ImageView = itemView.findViewById(R.id.imgAppIcon)
        private val tvName: TextView = itemView.findViewById(R.id.tvAppName)
        private val tvPackage: TextView = itemView.findViewById(R.id.tvPackageName)
        private val tvRisk: TextView = itemView.findViewById(R.id.tvRiskLevel)
        private val tvScore: TextView = itemView.findViewById(R.id.tvRiskScore)
        private val tvReasons: TextView = itemView.findViewById(R.id.tvRiskReasons)
        private val btnRemove: Button = itemView.findViewById(R.id.btnRemove)
        private val cardBg: View = itemView.findViewById(R.id.cardBackground)

        fun bind(app: AppRiskInfo) {
            tvName.text = app.appName
            tvPackage.text = app.packageName
            tvScore.text = "Risk Score: ${app.riskScore}/100"
            tvReasons.text = app.riskReasons.joinToString("\n")

            if (app.icon != null) {
                imgIcon.setImageDrawable(app.icon)
            }

            when (app.riskLevel) {
                RiskLevel.HIGH -> {
                    tvRisk.text = "🔴 HIGH RISK"
                    tvRisk.setTextColor(0xFFD32F2F.toInt())
                    cardBg.setBackgroundColor(0xFFFFEBEE.toInt())
                }
                RiskLevel.MEDIUM -> {
                    tvRisk.text = "🟡 MEDIUM RISK"
                    tvRisk.setTextColor(0xFFF57F17.toInt())
                    cardBg.setBackgroundColor(0xFFFFFDE7.toInt())
                }
                RiskLevel.LOW -> {
                    tvRisk.text = "🟢 LOW RISK"
                    tvRisk.setTextColor(0xFF2E7D32.toInt())
                    cardBg.setBackgroundColor(0xFFE8F5E9.toInt())
                }
            }

            btnRemove.setOnClickListener {
                onRemoveClick(app)
            }
        }
    }
}