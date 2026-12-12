package app.vigie.ui

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.vigie.VigieApp
import app.vigie.alert.label
import app.vigie.data.Event
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.export.Exporter
import app.vigie.monitor.MonitorService
import app.vigie.response.Action
import app.vigie.root.Root
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as VigieApp
        setContent {
            val dark = isSystemInDarkTheme()
            MaterialTheme(colorScheme = if (dark) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) { VigieScreen(app) }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VigieScreen(app: VigieApp) {
    var tab by remember { mutableIntStateOf(0) }
    Scaffold(
        topBar = { TopAppBar(title = { Text("Vigie") }) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(tab == 0, { tab = 0 }, { Icon(Icons.Default.Shield, null) }, label = { Text("État") })
                NavigationBarItem(tab == 1, { tab = 1 }, { Icon(Icons.Default.List, null) }, label = { Text("Journal") })
                NavigationBarItem(tab == 2, { tab = 2 }, { Icon(Icons.Default.Settings, null) }, label = { Text("Réglages") })
            }
        },
    ) { pad ->
        Box(Modifier.padding(pad)) {
            when (tab) {
                0 -> Dashboard(app)
                1 -> Journal(app)
                else -> SettingsScreen(app)
            }
        }
    }
}

// ---------------------------------------------------------------- État

@Composable
private fun Dashboard(app: VigieApp) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var enabled by remember { mutableStateOf(app.prefs.protectionEnabled) }
    var rooted by remember { mutableStateOf<Boolean?>(null) }
    var iocCount by remember { mutableIntStateOf(app.prefs.iocCount) }
    var iocBusy by remember { mutableStateOf(false) }
    var iocMsg by remember { mutableStateOf<String?>(null) }
    val alerts by app.db.events().unacknowledgedCount(Severity.MEDIUM).collectAsState(initial = 0)
    val privateDnsStrict = remember {
        Settings.Global.getString(ctx.contentResolver, "private_dns_mode") == "hostname"
    }

    LaunchedEffect(Unit) { rooted = withContext(Dispatchers.IO) { Root.available() } }

    fun startProtection() {
        app.prefs.protectionEnabled = true; enabled = true
        MonitorService.start(ctx)
    }
    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { startProtection() }
    val notifLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        val prep = VpnService.prepare(ctx)
        if (prep != null && app.prefs.dnsFilterEnabled) vpnLauncher.launch(prep) else startProtection()
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(colors = CardDefaults.cardColors(
            containerColor = if (enabled) Color(0xFF1E6B3A) else MaterialTheme.colorScheme.surfaceVariant)) {
            Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (enabled) "Protection active" else "Protection inactive",
                        style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                        color = if (enabled) Color.White else MaterialTheme.colorScheme.onSurfaceVariant)
                    if (alerts > 0) Text("$alerts alerte(s) à examiner", color = if (enabled) Color.White else Color.Unspecified)
                }
                Switch(checked = enabled, onCheckedChange = { on ->
                    if (on) {
                        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS)
                            != PackageManager.PERMISSION_GRANTED) notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        else {
                            val prep = VpnService.prepare(ctx)
                            if (prep != null && app.prefs.dnsFilterEnabled) vpnLauncher.launch(prep) else startProtection()
                        }
                    } else {
                        app.prefs.protectionEnabled = false; enabled = false
                        MonitorService.stop(ctx)
                    }
                })
            }
        }

        StatusRow("Accès root", when (rooted) { null -> "vérification…"; true -> "accordé"; false -> "absent : surveillance limitée" }, rooted == true)
        StatusRow("Module Xposed", if (app.hookActive) "actif (temps réel)" else "aucun événement reçu (activez « Vigie » dans Vector ou LSPosed, portée « Framework système »)", app.hookActive)
        StatusRow("Indicateurs de compromission", if (iocCount > 0) "$iocCount indicateurs" else "pas encore téléchargés", iocCount > 0)
        if (privateDnsStrict) {
            StatusRow("DNS privé", "mode « fournisseur » actif : il contourne le filtrage DNS. Repassez-le sur « Automatique ».", false)
        }

        OutlinedButton(enabled = !iocBusy, onClick = {
            iocBusy = true; iocMsg = null
            scope.launch {
                iocMsg = runCatching { app.iocs.refresh(); "Mis à jour" }.getOrElse { "Échec : ${it.message}" }
                iocCount = app.prefs.iocCount; iocBusy = false
            }
        }) { Text(if (iocBusy) "Téléchargement…" else "Mettre à jour les indicateurs") }
        iocMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

        Spacer(Modifier.height(8.dp))
        Button(
            onClick = { scope.launch { app.responder.panic() } },
            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFB3261E)),
            modifier = Modifier.fillMaxWidth().height(56.dp),
        ) { Icon(Icons.Default.Warning, null); Spacer(Modifier.width(8.dp)); Text("PANIQUE : tout couper") }
        Text("Active le mode avion. La tuile « Panique » des réglages rapides fait la même chose.",
            style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun StatusRow(title: String, value: String, good: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(if (good) Icons.Default.CheckCircle else Icons.Default.Info, null,
            tint = if (good) Color(0xFF2E7D32) else Color(0xFFE65100))
        Spacer(Modifier.width(12.dp))
        Column { Text(title, fontWeight = FontWeight.SemiBold); Text(value, style = MaterialTheme.typography.bodySmall) }
    }
}

// ---------------------------------------------------------------- Journal

@Composable
private fun Journal(app: VigieApp) {
    var min by remember { mutableStateOf(Severity.LOW) }
    val events by remember(min) { app.db.events().observe(min) }.collectAsState(initial = emptyList())
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.padding(8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            for (s in listOf(Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH)) {
                FilterChip(selected = min == s, onClick = { min = s }, label = { Text("≥ ${s.label()}") })
            }
        }
        TextButton(onClick = { scope.launch { app.db.events().acknowledgeAll() } }, modifier = Modifier.padding(horizontal = 8.dp)) {
            Text("Tout marquer comme vu")
        }
        if (events.isEmpty()) Text("Aucun événement.", Modifier.padding(16.dp))
        LazyColumn(contentPadding = PaddingValues(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(events, key = { it.id }) { e ->
                EventCard(e, onAllow = if (e.severity >= Severity.LOW && e.source != Source.RESPONSE &&
                    e.source != Source.SYSTEM) ({ app.events.allow(e) }) else null)
            }
        }
    }
}

private val dateFmt = SimpleDateFormat("dd/MM HH:mm:ss", Locale.FRANCE)

@Composable
private fun EventCard(e: Event, onAllow: (() -> Unit)?) {
    var allowed by remember { mutableStateOf(false) }
    val color = when (e.severity) {
        Severity.CRITICAL -> Color(0xFFB3261E); Severity.HIGH -> Color(0xFFE65100)
        Severity.MEDIUM -> Color(0xFFF9A825); Severity.LOW -> Color(0xFF1565C0); Severity.INFO -> Color.Gray
    }
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(12.dp)) {
            Box(Modifier.width(4.dp).height(48.dp).padding(end = 0.dp)) {
                Surface(color = color, modifier = Modifier.fillMaxSize()) {}
            }
            Spacer(Modifier.width(10.dp))
            Column {
                Text("${dateFmt.format(Date(e.ts))} · ${e.source.name.lowercase()} · ${e.severity.label()}",
                    style = MaterialTheme.typography.labelSmall)
                Text(e.title, fontWeight = if (e.acknowledged) FontWeight.Normal else FontWeight.Bold)
                if (e.detail.isNotEmpty()) Text(e.detail, style = MaterialTheme.typography.bodySmall)
                if (onAllow != null) {
                    TextButton(enabled = !allowed, onClick = { onAllow(); allowed = true }, contentPadding = PaddingValues(0.dp)) {
                        Text(if (allowed) "Autorisé : ne sera plus signalé"
                             else "C'est normal : ne plus signaler" + (e.pkg?.let { " pour ${it.substringAfterLast('.')}" } ?: ""))
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- Réglages

@Composable
private fun SettingsScreen(app: VigieApp) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val blocked by app.db.blocks().observe().collectAsState(initial = emptyList())
    var dnsFilter by remember { mutableStateOf(app.prefs.dnsFilterEnabled) }
    var upstream by remember { mutableStateOf(app.prefs.upstreamDns) }
    var poll by remember { mutableFloatStateOf(app.prefs.pollSeconds.toFloat()) }
    var msg by remember { mutableStateOf<String?>(null) }

    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) scope.launch {
            msg = runCatching { Exporter.write(ctx, uri); "Journal exporté." }.getOrElse { "Échec : ${it.message}" }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Notifications", style = MaterialTheme.typography.titleMedium)
        Text("Les événements moins graves restent visibles dans le journal, sans notification.",
            style = MaterialTheme.typography.bodySmall)
        NotifyThresholdRow(app)

        HorizontalDivider()
        Text("Réactions automatiques", style = MaterialTheme.typography.titleMedium)
        Text("Pour chaque réaction, choisissez à partir de quelle gravité elle s'applique sans vous demander.",
            style = MaterialTheme.typography.bodySmall)
        for (a in Action.entries) ThresholdRow(app, a)

        HorizontalDivider()
        Text("Filtrage DNS", style = MaterialTheme.typography.titleMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Bloquer les domaines malveillants", Modifier.weight(1f))
            Switch(dnsFilter, { dnsFilter = it; app.prefs.dnsFilterEnabled = it })
        }
        OutlinedTextField(upstream, { upstream = it }, label = { Text("Résolveur amont (IP)") }, singleLine = true)
        TextButton(onClick = {
            if (Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(upstream.trim())) { app.prefs.upstreamDns = upstream.trim(); msg = "Résolveur enregistré." }
            else msg = "Adresse IPv4 invalide."
        }) { Text("Enregistrer le résolveur") }

        Text("Domaines bloqués (${blocked.size})", fontWeight = FontWeight.SemiBold)
        for (b in blocked) Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) { Text(b.domain); Text(b.reason, style = MaterialTheme.typography.bodySmall) }
            IconButton({ scope.launch { app.db.blocks().remove(b.domain) } }) { Icon(Icons.Default.Delete, "Retirer") }
        }

        HorizontalDivider()
        var allowedKeys by remember { mutableStateOf(app.prefs.allowed.sorted()) }
        Text("Alertes autorisées (${allowedKeys.size})", style = MaterialTheme.typography.titleMedium)
        if (allowedKeys.isEmpty()) Text("Aucune. Dans le journal, « C'est normal » ajoute une alerte ici.", style = MaterialTheme.typography.bodySmall)
        for (k in allowedKeys) Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(k.substringAfter('|'), fontWeight = FontWeight.SemiBold)
                Text("règle : " + k.substringBefore('|'), style = MaterialTheme.typography.bodySmall)
            }
            IconButton({ app.events.disallow(k); allowedKeys = app.prefs.allowed.sorted() }) { Icon(Icons.Default.Delete, "Retirer") }
        }

        HorizontalDivider()
        Text("Fréquence d'analyse : ${poll.toInt()} s", style = MaterialTheme.typography.titleMedium)
        Slider(poll, { poll = it }, valueRange = 10f..120f, onValueChangeFinished = { app.prefs.pollSeconds = poll.toInt() })
        Text("Plus court = détection plus rapide, mais plus de batterie.", style = MaterialTheme.typography.bodySmall)

        HorizontalDivider()
        Button({ exportLauncher.launch("vigie-${System.currentTimeMillis() / 1000}.json") }) { Text("Exporter le journal (JSON)") }
        OutlinedButton({
            scope.launch { app.db.baseline().clear(); msg = "Références effacées : l'état actuel deviendra la nouvelle référence." }
        }) { Text("Réinitialiser les références système") }
        msg?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NotifyThresholdRow(app: VigieApp) {
    var current by remember { mutableStateOf(app.prefs.notifyMin) }
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(open, { open = it }) {
        OutlinedTextField(
            value = "Notifier à partir de « ${current.label()} »", onValueChange = {}, readOnly = true,
            modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).fillMaxWidth(),
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(open) },
        )
        ExposedDropdownMenu(open, { open = false }) {
            for (o in listOf(Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)) DropdownMenuItem(
                text = { Text("à partir de « ${o.label()} »") },
                onClick = { current = o; app.prefs.notifyMin = o; open = false },
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ThresholdRow(app: VigieApp, a: Action) {
    var current by remember { mutableStateOf(app.prefs.autoThreshold(a.name)) }
    var open by remember { mutableStateOf(false) }
    val options = listOf<Severity?>(null, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    Column {
        Text(a.label, fontWeight = FontWeight.SemiBold)
        Text(a.description, style = MaterialTheme.typography.bodySmall)
        ExposedDropdownMenuBox(open, { open = it }) {
            OutlinedTextField(
                value = current?.let { "dès « ${it.label()} »" } ?: "désactivée",
                onValueChange = {}, readOnly = true,
                modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).fillMaxWidth(),
                trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(open) },
            )
            ExposedDropdownMenu(open, { open = false }) {
                for (o in options) DropdownMenuItem(
                    text = { Text(o?.let { "dès « ${it.label()} »" } ?: "désactivée") },
                    onClick = { current = o; app.prefs.setAutoThreshold(a.name, o); open = false },
                )
            }
        }
    }
}
