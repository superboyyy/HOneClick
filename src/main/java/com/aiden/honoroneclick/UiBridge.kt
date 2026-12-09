package com.aiden.honoroneclick

import android.content.Context
import android.os.Build
import android.system.Os
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.ComposeView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

const val APP_VERSION_LABEL = BuildConfig.VERSION_NAME

enum class AppLanguage { ZH, EN }

data class RootManagerSpec(
    val key: String,
    val displayName: String,
    val packageName: String,
    val versionCode: Long,
    val certSha256: String,
    val apkAsset: String,
    val apkSha256: String,
    val ksudAsset: String,
    val lkmDir: String,
    val symsDir: String,
    val legacyLkm: Map<String, String>,
    val legacySyms: Map<String, String>,
    val koSyms117: String,
    val experimental: Boolean = false
)

object Managers {
    private const val PREFS = "honeclick_prefs"
    private const val KEY_MANAGER = "manager_key"

    private val all = listOf(
        RootManagerSpec(
            key = "kernelsu",
            displayName = "KernelSU",
            packageName = "me.weishu.kernelsu",
            versionCode = 32680L,
            certSha256 = "c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6",
            apkAsset = if (BuildConfig.FLAVOR == "multi") "managers/kernelsu/manager.apk" else "KernelSUManager.apk",
            apkSha256 = "b4a059ace71de2fa65cc7f12b1c58d55fc23ab25e057ee4230ce779742abe450",
            ksudAsset = if (BuildConfig.FLAVOR == "multi") "managers/kernelsu/ksud" else "ksud",
            lkmDir = if (BuildConfig.FLAVOR == "multi") "managers/kernelsu/lkm" else "lkm",
            symsDir = if (BuildConfig.FLAVOR == "multi") "managers/kernelsu/syms" else "syms",
            legacyLkm = if (BuildConfig.FLAVOR == "multi") mapOf(
                "109" to "managers/kernelsu/legacy/109.ko",
                "115" to "managers/kernelsu/legacy/115.ko",
                "117" to "managers/kernelsu/legacy/117.ko"
            ) else mapOf(
                "109" to "ksu-template.ko",
                "115" to "ksu-template-115.ko",
                "117" to "ksu-template-117.ko"
            ),
            legacySyms = mapOf("109" to "syms.txt", "115" to "syms-115.txt", "117" to "syms-117.txt"),
            koSyms117 = if (BuildConfig.FLAVOR == "multi") "managers/kernelsu/legacy/ko_syms-117.txt" else "ko_syms-117.txt"
        ),
        RootManagerSpec(
            key = "sukisu",
            displayName = "SukiSU",
            packageName = "com.sukisu.ultra",
            versionCode = 41150L,
            certSha256 = "947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef",
            apkAsset = if (BuildConfig.FLAVOR == "multi") "managers/sukisu/manager.apk" else "SukiSUManager.apk",
            apkSha256 = "6fe64e7bcf9fd768c58f46afea2f27ee9fb85d2783472a7e81334df21e700636",
            ksudAsset = if (BuildConfig.FLAVOR == "multi") "managers/sukisu/ksud" else "ksud",
            lkmDir = if (BuildConfig.FLAVOR == "multi") "managers/sukisu/lkm" else "lkm",
            symsDir = if (BuildConfig.FLAVOR == "multi") "managers/sukisu/syms" else "syms",
            legacyLkm = if (BuildConfig.FLAVOR == "multi") mapOf(
                "109" to "managers/sukisu/legacy/109.ko",
                "115" to "managers/sukisu/legacy/115.ko",
                "117" to "managers/sukisu/legacy/117.ko"
            ) else mapOf(
                "109" to "sukisu-template-109.ko",
                "115" to "sukisu-template-115.ko",
                "117" to "sukisu-template-117.ko"
            ),
            legacySyms = mapOf("109" to "syms.txt", "115" to "syms-115.txt", "117" to "syms-117.txt"),
            koSyms117 = if (BuildConfig.FLAVOR == "multi") "managers/sukisu/legacy/ko_syms-117.txt" else "ko_syms-sukisu117.txt"
        ),
        RootManagerSpec(
            key = "finasu",
            displayName = "FinaSU",
            packageName = "me.yuki.fina",
            versionCode = 33244L,
            certSha256 = "2d89b50aaf1db013c2b6738f973f48b62ea21a3a8d7216bfec3521065d448458",
            apkAsset = "managers/finasu/manager.apk",
            apkSha256 = "cc3207f4f56f7e69e16a5746bf495180db9ff2864e4f298017d1bc1109437d93",
            ksudAsset = "managers/finasu/ksud",
            lkmDir = "managers/finasu/lkm",
            symsDir = "managers/finasu/syms",
            legacyLkm = mapOf(
                "109" to "managers/finasu/legacy/109.ko",
                "115" to "managers/finasu/legacy/115.ko",
                "117" to "managers/finasu/legacy/117.ko"
            ),
            legacySyms = mapOf("109" to "syms.txt", "115" to "syms-115.txt", "117" to "syms-117.txt"),
            koSyms117 = "managers/finasu/legacy/ko_syms-117.txt",
            experimental = true
        )
    )

    @JvmStatic
    fun supported(): List<RootManagerSpec> {
        val keys = BuildConfig.SUPPORTED_MANAGERS.split(',').map { it.trim() }.toSet()
        return all.filter { it.key in keys }
    }

    @JvmStatic
    fun default(): RootManagerSpec {
        val supported = supported()
        return supported.firstOrNull { it.key == BuildConfig.DEFAULT_MANAGER }
            ?: supported.firstOrNull()
            ?: all.first()
    }

    @JvmStatic
    fun byKey(key: String): RootManagerSpec? = all.firstOrNull { it.key == key }

    @JvmStatic
    fun current(context: Context): RootManagerSpec {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val key = prefs.getString(KEY_MANAGER, null)
        val supported = supported()
        return supported.firstOrNull { it.key == key } ?: default()
    }

    @JvmStatic
    fun select(context: Context, key: String): RootManagerSpec {
        val spec = byKey(key) ?: default()
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_MANAGER, spec.key).apply()
        return spec
    }
}

enum class StageStatus {
    RUNNING,
    DONE,
    FAILED
}

enum class StatusTone {
    IDLE,
    WARNING,
    READY,
    RUNNING,
    SUCCESS,
    ERROR
}

data class StageProgress(
    val title: String,
    val status: StageStatus,
    val durationMs: Long,
    val startedAt: Long
)

data class LogEntry(
    val timestamp: String,
    val message: String,
    val isError: Boolean
)

data class UiText(val key: String, val args: List<String> = emptyList()) {
    fun resolve(): String {
        val template = I18n.t(key)
        val text = if (args.isEmpty()) {
            template
        } else {
            String.format(Locale.ROOT, template, *args.toTypedArray())
        }
        return I18n.dynamic(text)
    }

    companion object {
        @JvmStatic
        fun of(key: String): UiText = UiText(key)

        @JvmStatic
        fun of(key: String, vararg args: String): UiText = UiText(key, args.toList())
    }
}

enum class ExploitChoice(val label: String) {
    AUTO("自动"),
    CVE_99491("99491"),
    CVE_98260("98260"),
    CVE_99235("99235")
}

data class SupportedKernelSpec(
    val index: Int,
    val version: String,
    val routes: List<ExploitChoice>,
    val preferredRoute: ExploitChoice,
    val expAsset: String = "exp117",
    val symsAsset: String = "",
    val lkmAsset: String = "",
    val expName: String = "exp117",
    val symsName: String = "ko_syms-117.txt",
    val lkmName: String = "ksu-template-117.ko",
    val profileAsset: String = "",
    val lkmPatched: Boolean = false
)

object SupportedKernels {
    // 2.1 Alpha 3 dedicated test build: keep only the 5.15.194 kernel family.
    val entries: List<SupportedKernelSpec> = listOf(
        SupportedKernelSpec(
            index = 1,
            version = "6.18.21-android17-5-gfee2325de189-abogki572422516-4k",
            routes = listOf(ExploitChoice.CVE_99491, ExploitChoice.CVE_98260),
            preferredRoute = ExploitChoice.CVE_99491
        ),
        SupportedKernelSpec(
            index = 2,
            version = "6.18.21-android17-5-ge186062ea75f-abogki564062290-4k",
            routes = listOf(ExploitChoice.CVE_98260),
            preferredRoute = ExploitChoice.CVE_98260
        ),
        SupportedKernelSpec(
            index = 3,
            version = "6.18.21-android17-5-g928d1bb4f1d7-abogki542339678-4k",
            routes = listOf(ExploitChoice.CVE_98260),
            preferredRoute = ExploitChoice.CVE_98260
        ),
        SupportedKernelSpec(
            index = 4,
            version = "5.15.194-android13-8-00038-g853eb7b6b965-ab15936612",
            routes = listOf(ExploitChoice.CVE_99235),
            preferredRoute = ExploitChoice.CVE_99235,
            expAsset = "exp/ELI-125",
            symsAsset = "syms/ELI-125.txt",
            lkmAsset = "lkm/ELI-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko",
            profileAsset = "99235/profiles/ELI-125.profile"
        ),
        SupportedKernelSpec(
            index = 5,
            version = "5.15.194-android13-8-gd1cdcc28f0f7",
            routes = listOf(ExploitChoice.CVE_99235),
            preferredRoute = ExploitChoice.CVE_99235,
            expAsset = "exp/PGS-125",
            symsAsset = "syms/PGS-125.txt",
            lkmAsset = "lkm/PGS-125-pgoff.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko",
            profileAsset = "99235/profiles/PGS-125.profile",
            lkmPatched = true
        ),
        SupportedKernelSpec(
            index = 5,
            version = "6.1.157-android14-11-g0587e0ec075e",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/FCP-125",
            symsAsset = "syms/FCP-125.txt",
            lkmAsset = "lkm/FCP-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 6,
            version = "6.1.157-android14-11-g17aaa32c57d4",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/CGL-125",
            symsAsset = "syms/CGL-125.txt",
            lkmAsset = "lkm/CGL-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 7,
            version = "6.1.157-android14-11-g2089e0a5e930",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/CGA-125",
            symsAsset = "syms/CGA-125.txt",
            lkmAsset = "lkm/CGA-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 8,
            version = "6.1.157-android14-11-gce4c681b9fb2",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/ROD2-125",
            symsAsset = "syms/ROD2-125.txt",
            lkmAsset = "lkm/ROD2-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 9,
            version = "6.1.157-android14-11-ge27fb19dd3b8",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/DNP-125",
            symsAsset = "syms/DNP-125.txt",
            lkmAsset = "lkm/DNP-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 10,
            version = "6.1.157-android14-11-geea2a15bc40e",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/BVL-125",
            symsAsset = "syms/BVL-125.txt",
            lkmAsset = "lkm/BVL-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 11,
            version = "6.1.157-android14-11-gff6ee03ef986",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/ROL-125",
            symsAsset = "syms/ROL-125.txt",
            lkmAsset = "lkm/ROL-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 12,
            version = "6.12.81-android16-6-g52d15df5db87-abogki576042287-4k",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/MLM-125",
            symsAsset = "syms/MLM-125.txt",
            lkmAsset = "lkm/MLM-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 13,
            version = "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/AAP-125",
            symsAsset = "syms/AAP-125.txt",
            lkmAsset = "lkm/AAP-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 14,
            version = "6.18.21-android17-5-gd8d5fa48deb7-abogki586114169-4k",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/BRM-125",
            symsAsset = "syms/BRM-125.txt",
            lkmAsset = "lkm/BRM-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 15,
            version = "6.6.118-android15-8-gc901ea41aa32-ab15981388-4k",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/VKJ-125",
            symsAsset = "syms/VKJ-125.txt",
            lkmAsset = "lkm/VKJ-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 16,
            version = "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/AAK-125",
            symsAsset = "syms/AAK-125.txt",
            lkmAsset = "lkm/AAK-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        ),
        SupportedKernelSpec(
            index = 17,
            version = "6.6.139-android15-8-g51a21ba1eeac-abogki583315530-4k",
            routes = listOf(ExploitChoice.CVE_99491),
            preferredRoute = ExploitChoice.CVE_99491,
            expAsset = "exp/BRS-125",
            symsAsset = "syms/BRS-125.txt",
            lkmAsset = "lkm/BRS-125.ko",
            expName = "exp125",
            symsName = "ko_syms-125.txt",
            lkmName = "ksu-template-125.ko"
        )
    ).filter { it.version.startsWith("5.15.194-") }
        .mapIndexed { index, spec -> spec.copy(index = index + 1) }

    @JvmStatic
    fun find(kernel: String?): SupportedKernelSpec? {
        if (kernel.isNullOrBlank()) return null
        val trimmed = kernel.trim()
        return entries.firstOrNull { it.version == trimmed }
    }

    @JvmStatic
    fun supports99491(kernel: String?): Boolean {
        val spec = find(kernel) ?: return false
        return ExploitChoice.CVE_99491 in spec.routes
    }

    @JvmStatic
    fun supports98260(kernel: String?): Boolean {
        val spec = find(kernel) ?: return false
        return ExploitChoice.CVE_98260 in spec.routes
    }

    @JvmStatic
    fun recommendedFor(kernel: String?): ExploitChoice {
        return find(kernel)?.preferredRoute ?: ExploitChoice.CVE_98260
    }
}

class UiState {
    companion object {
        private const val MAX_LOG_ENTRIES = 250

        private fun readInitialKernel(): String {
            return try {
                Os.uname()?.release?.trim().orEmpty()
            } catch (_: Throwable) {
                System.getProperty("os.version")?.trim().orEmpty()
            }
        }

        private fun currentTimeString(): String {
            return SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(Date())
        }
    }

    var statusTitle by mutableStateOf(UiText("等待 Shizuku"))
    var statusDetail by mutableStateOf(UiText("先通过无线调试启动原版 Shizuku 服务"))
    var statusTone by mutableStateOf(StatusTone.WARNING)
    var statusActive by mutableStateOf(false)

    var shizukuState by mutableStateOf("未连接")
    var shizukuReady by mutableStateOf(false)
    var shizukuTone by mutableStateOf(StatusTone.WARNING)

    var kernelState by mutableStateOf("待检查")
    var managerInstalled by mutableStateOf(false)
    var managerTone by mutableStateOf(StatusTone.IDLE)
    var managerKey by mutableStateOf(BuildConfig.DEFAULT_MANAGER)
    var managerName by mutableStateOf(Managers.default().displayName)
    var language by mutableStateOf(AppLanguage.ZH)
        private set

    var currentKernel by mutableStateOf(readInitialKernel())
    var exploitChoice by mutableStateOf(ExploitChoice.AUTO)
    var progress by mutableFloatStateOf(4f)
    var logEntries by mutableStateOf<List<LogEntry>>(emptyList())
    var stages by mutableStateOf<List<StageProgress>>(emptyList())
    var busy by mutableStateOf(false)
    var rootReady by mutableStateOf(false)

    val model: String =
        Build.MODEL?.uppercase(Locale.ROOT) ?: "UNKNOWN"
    val device: String =
        Build.DEVICE?.uppercase(Locale.ROOT) ?: "UNKNOWN"

    val matchedKernel: SupportedKernelSpec?
        get() = SupportedKernels.find(currentKernel)

    val kernelSupported: Boolean
        get() = matchedKernel != null

    val supports99491: Boolean
        get() = SupportedKernels.supports99491(currentKernel)

    val errorCount: Int
        get() = logEntries.count { it.isError }

    fun setManager(key: String, name: String) {
        managerKey = key
        managerName = name
    }

    fun updateLanguage(lang: AppLanguage) {
        language = lang
    }

    fun setStatus(title: String, detail: String, tone: StatusTone, active: Boolean) {
        setStatus(UiText(title), UiText(detail), tone, active)
    }

    fun setStatus(title: String, detail: UiText, tone: StatusTone, active: Boolean) {
        setStatus(UiText(title), detail, tone, active)
    }

    fun setStatus(title: UiText, detail: String, tone: StatusTone, active: Boolean) {
        setStatus(title, UiText(detail), tone, active)
    }

    fun setStatus(title: UiText, detail: UiText, tone: StatusTone, active: Boolean) {
        statusTitle = title
        statusDetail = detail
        statusTone = tone
        statusActive = active
    }

    fun updateShizuku(label: String, ready: Boolean, tone: StatusTone) {
        shizukuState = label
        shizukuReady = ready
        shizukuTone = tone
    }

    fun updateManager(label: String, installed: Boolean, tone: StatusTone) {
        kernelState = label
        managerInstalled = installed
        managerTone = tone
    }

    fun updateKernel(kernel: String) {
        val trimmed = kernel.trim()
        if (trimmed.isEmpty()) return
        currentKernel = trimmed
        val spec = SupportedKernels.find(trimmed)
        if (exploitChoice != ExploitChoice.AUTO &&
            (spec == null || exploitChoice !in spec.routes)) {
            exploitChoice = ExploitChoice.AUTO
        }
    }

    fun appendLog(text: String, isError: Boolean) {
        val cleaned = text.trim()
        if (cleaned.isEmpty()) return
        val next = logEntries + LogEntry(
            timestamp = currentTimeString(),
            message = cleaned,
            isError = isError
        )
        logEntries = if (next.size > MAX_LOG_ENTRIES) {
            next.takeLast(MAX_LOG_ENTRIES)
        } else {
            next
        }
    }

    fun clearLogs() {
        logEntries = emptyList()
    }

    fun resetStages() {
        stages = emptyList()
    }

    fun startStage(title: String) {
        val now = System.currentTimeMillis()
        stages = stages.map {
            if (it.status == StageStatus.RUNNING)
                it.copy(
                    status = StageStatus.DONE,
                    durationMs = (now - it.startedAt).coerceAtLeast(0L)
                )
            else it
        } + StageProgress(title, StageStatus.RUNNING, 0L, now)
    }

    fun completeCurrentStage() {
        finishCurrentStage(StageStatus.DONE)
    }

    fun failCurrentStage() {
        finishCurrentStage(StageStatus.FAILED)
    }

    private fun finishCurrentStage(status: StageStatus) {
        val now = System.currentTimeMillis()
        stages = stages.map {
            if (it.status == StageStatus.RUNNING)
                it.copy(
                    status = status,
                    durationMs = (now - it.startedAt).coerceAtLeast(0L)
                )
            else it
        }
    }
}

interface UiActions {
    fun onConnectShizuku()
    fun onOpenKernelSu()
    fun onStartRoot()
    fun onSelectExploit(choice: ExploitChoice)
    fun onClearLogs()
    fun onSelectManager(key: String)
    fun onToggleLanguage()
}

object ComposeBridge {
    @JvmStatic
    fun attach(view: ComposeView, state: UiState, actions: UiActions) {
        view.setContent {
            LiquidGlassScreen(state = state, actions = actions)
        }
    }
}
