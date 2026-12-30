package dev.rustmail

import android.Manifest
import android.accounts.AccountManager
import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

class MainActivity : FragmentActivity() {
    private var unlocked by mutableStateOf(false)
    private var darkAmoled by mutableStateOf(false)
    private var screenIntent by mutableStateOf<Intent?>(null)
    private val login by viewModels<GoogleLogin>()
    private var screenIssue by mutableStateOf<Int?>(null)
    private val uiMutex = Mutex()
    private var refreshAfter = 0L
    private var pendingConfig by mutableStateOf<PushConfig?>(null)
    private val chooseConfig = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) perform {
            pendingConfig = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                runCatching {
                    checkNotNull(contentResolver.openInputStream(uri)).bufferedReader().use { reader ->
                        val data = StringBuilder()
                        val chunk = CharArray(1024)
                        while (true) {
                            val count = reader.read(chunk)
                            if (count < 0) break
                            require(data.length + count <= 8192)
                            data.append(chunk, 0, count)
                        }
                        PushConfig.parse(data.toString())
                    }
                }.getOrElse { throw MailFault("push_config_invalid") }
            }
        }
    }

    private val pickAccount = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val email = if (result.resultCode == Activity.RESULT_OK) {
            result.data?.getStringExtra(AccountManager.KEY_ACCOUNT_NAME)
        } else null
        login.selected(mail, email)
    }
    private val consent = registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
        if (result.data?.action == ActivityResultContracts.StartIntentSenderForResult.ACTION_INTENT_SENDER_REQUEST) {
            login.failedToLaunch()
        } else {
            login.consent(mail, result.resultCode == Activity.RESULT_OK, result.data)
        }
    }
    private val requestNotifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        unlocked = !appLocked()
        updateWindow()
        darkAmoled = mail.prefs.getBoolean("amoled", false)
        screenIntent = intent
        enableEdgeToEdge()
        setContent {
            val dark = isSystemInDarkTheme()
            val base = if (Build.VERSION.SDK_INT >= 31) {
                if (dark) dynamicDarkColorScheme(this) else dynamicLightColorScheme(this)
            } else if (dark) darkColorScheme(primary = Color(0xFF9DD5BA))
            else lightColorScheme(primary = Color(0xFF356451), primaryContainer = Color(0xFFBBE9D3))
            val colors = if (dark && darkAmoled) base.copy(surface = Color.Black, background = Color.Black,
                surfaceContainer = Color(0xFF101411), surfaceContainerLow = Color.Black) else base
            MaterialTheme(colorScheme = colors) {
                if (unlocked) {
                    MailScreen()
                    LoginFeedback()
                } else Surface(Modifier.fillMaxSize()) {
                    Box(Modifier.safeDrawingPadding().fillMaxSize(), contentAlignment = Alignment.Center) {
                        Button(onClick = { biometric { unlocked = true } }) { Text(stringResource(R.string.unlock)) }
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val now = android.os.SystemClock.elapsedRealtime()
        if (now >= refreshAfter) {
            refreshAfter = now + 20_000
            MailSync.enqueue(this, foreground = true)
        }
    }

    override fun onStop() {
        if (appLocked()) unlocked = false
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        screenIntent = intent
    }

    private fun appLocked() = mail.prefs.getBoolean("app_lock", false)

    private fun updateWindow() {
        if (appLocked()) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    private fun biometric(success: () -> Unit) {
        val authenticators = if (Build.VERSION.SDK_INT >= 30) BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL else BiometricManager.Authenticators.BIOMETRIC_STRONG
        if (BiometricManager.from(this).canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            screenIssue = R.string.biometrics_unavailable
            Toast.makeText(this, R.string.biometrics_unavailable, Toast.LENGTH_LONG).show()
            return
        }
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) { success() }
            })
        val info = BiometricPrompt.PromptInfo.Builder().setTitle(getString(R.string.unlock))
            .setAllowedAuthenticators(authenticators)
        if (Build.VERSION.SDK_INT < 30) info.setNegativeButtonText(getString(R.string.cancel))
        prompt.authenticate(info.build())
    }

    private fun noticePermission() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun selectGoogle(request: LoginTarget) {
        if (login.state != LoginState.Idle) return
        val services = GoogleApiAvailability.getInstance()
        val status = services.isGooglePlayServicesAvailable(this)
        login.start(mail, request, available = status == ConnectionResult.SUCCESS)
        if (login.state != LoginState.Picking) return
        try {
            pickAccount.launch(AccountManager.newChooseAccountIntent(null, null, arrayOf("com.google"),
                null, null, null, null))
        } catch (_: android.content.ActivityNotFoundException) {
            login.failedToLaunch()
        } catch (_: SecurityException) {
            login.failedToLaunch()
        }
    }

    @Composable
    private fun LoginFeedback() {
        when (val state = login.state) {
            LoginState.Idle, LoginState.Picking, LoginState.Waiting -> Unit
            is LoginState.Consent -> LaunchedEffect(state) {
                try {
                    login.launched()
                    consent.launch(IntentSenderRequest.Builder(state.intent).build())
                } catch (_: android.content.ActivityNotFoundException) {
                    login.failedToLaunch()
                } catch (_: SecurityException) {
                    login.failedToLaunch()
                }
            }
            LoginState.Connected -> LaunchedEffect(state) {
                login.dismiss()
                noticePermission()
            }
            LoginState.Authorizing, LoginState.Verifying -> AlertDialog(
                onDismissRequest = {},
                title = { Text(stringResource(if (state == LoginState.Verifying) R.string.login_verifying
                    else R.string.login_authorizing)) },
                text = { LinearProgressIndicator(Modifier.fillMaxWidth()) },
                confirmButton = {}
            )
            is LoginState.Failure -> AlertDialog(
                onDismissRequest = login::dismiss,
                title = { Text(stringResource(R.string.login_failed)) },
                text = {
                    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(stringResource(state.message))
                        state.status?.let { Text(stringResource(R.string.login_status, it)) }
                        if (state.setup) {
                            var details by remember(state) { mutableStateOf(false) }
                            TextButton(onClick = { details = !details }) {
                                Text(stringResource(R.string.login_details))
                            }
                            if (details) {
                                Text(stringResource(R.string.login_setup))
                                val fingerprint = remember { signingFingerprint(this@MainActivity) }
                                if (fingerprint != null) SelectionContainer {
                                    Text("\u200E$packageName\n\u200ESHA-1  $fingerprint", style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = {
                        val request = login.target ?: LoginTarget.Picker
                        login.dismiss()
                        selectGoogle(request)
                    }) { Text(stringResource(R.string.login_retry)) }
                },
                dismissButton = { TextButton(onClick = login::dismiss) { Text(stringResource(R.string.cancel)) } }
            )
        }
    }

    private fun perform(block: suspend () -> Unit) {
        lifecycleScope.launch {
            uiMutex.withLock {
                try { block() }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) { screenIssue = issue(failure) }
            }
        }
    }

    private fun issue(error: Exception): Int = when ((error as? MailFault)?.code) {
        "authorization_required", "gmail_http_401", "gmail_http_403" -> R.string.authorization_required
        "invalid_input" -> R.string.invalid_input
        "attachment_too_large" -> R.string.attachment_limit
        "push_enrollment_failed" -> R.string.push_failed
        "push_config_invalid" -> R.string.push_invalid
        else -> R.string.operation_failed
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun MailScreen() {
        val version by MailEvents.version.collectAsState()
        var accounts by remember { mutableStateOf(emptyList<MailAccount>()) }
        var selected by remember { mutableStateOf<String?>(null) }
        var scope by remember { mutableStateOf("INBOX") }
        var query by remember { mutableStateOf("") }
        var limit by remember { mutableIntStateOf(1) }
        var page by remember { mutableStateOf("mail") }
        var detail by remember { mutableStateOf<MailRow?>(null) }
        var draft by remember { mutableStateOf<JSONObject?>(null) }
        var target by remember { mutableStateOf<String?>(null) }
        var rows by remember { mutableStateOf(emptyList<MailRow>()) }
        var remoteRows by remember { mutableStateOf<List<MailRow>?>(null) }
        var remotePage by remember { mutableStateOf("") }
        var labels by remember { mutableStateOf(emptyList<JSONObject>()) }
        var accountMenu by remember { mutableStateOf(false) }
        var folderMenu by remember { mutableStateOf(false) }
        var syncing by remember { mutableStateOf(false) }
        val snack = remember { SnackbarHostState() }
        val focused = accounts.find { it.id == selected }
        val defaultAccount = focused ?: accounts.firstOrNull()
        suspend fun refreshLabels(id: String?) {
            labels = if (id == null) emptyList() else (mail.call("labels", "account" to id) as JSONArray).objects()
        }
        LaunchedEffect(version, selected, scope, query, limit) {
            try {
                accounts = mail.accounts()
                if (selected != null && accounts.none { it.id == selected }) {
                    selected = null
                    scope = "INBOX"
                }
                refreshLabels(selected)
                if (query.isNotBlank()) delay(180)
                rows = (0 until limit).flatMap { index -> mail.list(selected, scope, query, index * 60) }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: Exception) { screenIssue = issue(failure) }
        }
        LaunchedEffect(selected, scope, query) {
            limit = 1
            remoteRows = null
            remotePage = ""
        }
        val error = screenIssue
        LaunchedEffect(error) {
            if (error != null) {
                val message = getString(error)
                snack.showSnackbar(message)
                if (screenIssue == error) screenIssue = null
            }
        }
        val pendingIntent = screenIntent
        LaunchedEffect(pendingIntent, accounts) {
            if (pendingIntent == null || accounts.isEmpty()) return@LaunchedEffect
            screenIntent = null
            val account = pendingIntent.getStringExtra("account") ?: return@LaunchedEffect
            val id = pendingIntent.getStringExtra("message") ?: return@LaunchedEffect
            val message = mail.call("message", "account" to account, "id" to id).objectOrNull()
            if (message != null) {
                detail = MailRow(account, message)
                page = "detail"
            }
        }
        val goBack: () -> Unit = { page = if (page == "compose" && detail != null) "detail" else "mail" }
        BackHandler(page != "mail", goBack)
        Scaffold(snackbarHost = { SnackbarHost(snack) }, containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                if (page != "mail" || accounts.isNotEmpty()) TopAppBar(title = {
                    if (page == "mail") {
                        Box {
                            TextButton(onClick = { accountMenu = true }) {
                                Text(focused?.email ?: stringResource(R.string.unified), maxLines = 1,
                                    overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.titleMedium)
                            }
                            DropdownMenu(accountMenu, { accountMenu = false }) {
                                DropdownMenuItem({ Text(stringResource(R.string.unified)) }, {
                                    selected = null; scope = "INBOX"; accountMenu = false
                                })
                                accounts.forEach { account ->
                                    DropdownMenuItem({ Text(account.email) }, {
                                        selected = account.id; scope = "INBOX"; accountMenu = false
                                    })
                                }
                            }
                        }
                    } else Text(stringResource(when (page) {
                        "settings" -> R.string.settings
                        "compose" -> R.string.compose
                        "drafts" -> R.string.drafts
                        else -> R.string.message
                    }))
                }, navigationIcon = {
                    if (page != "mail") TextButton(onClick = { onBackPressedDispatcher.onBackPressed() }) { Text(stringResource(R.string.back)) }
                }, actions = {
                    if (page == "mail") TextButton(onClick = { page = "settings" }) { Text(stringResource(R.string.settings)) }
                })
            }, floatingActionButton = {
                if (page == "mail" && defaultAccount != null) ExtendedFloatingActionButton(onClick = {
                    target = defaultAccount.id; draft = newDraft(); detail = null; page = "compose"
                }, text = { Text(stringResource(R.string.compose)) }, icon = { Text("+") })
            }) { padding ->
            Box(Modifier.padding(padding).fillMaxSize()) {
                when (page) {
                    "settings" -> SettingsPane(accounts)
                    "detail" -> detail?.let { row ->
                        MessagePane(row, accounts, onCompose = {
                            draft = it; target = row.account; page = "compose"
                        }, onClose = { detail = null; page = "mail" })
                    }
                    "compose" -> draft?.let { initial ->
                        ComposePane(initial, accounts, target, onAccount = { target = it }, onDone = goBack)
                    }
                    "drafts" -> defaultAccount?.let { account -> DraftsPane(account) {
                        draft = it; target = account.id; detail = null; page = "compose"
                    } }
                    else -> if (accounts.isEmpty()) {
                        Column(Modifier.align(Alignment.Center).widthIn(max = 420.dp)
                            .verticalScroll(rememberScrollState()).padding(28.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(16.dp)) {
                            androidx.compose.foundation.Image(painterResource(R.drawable.ic_mail), null,
                                modifier = Modifier.size(72.dp))
                            Text("RustMail", style = MaterialTheme.typography.displaySmall)
                            Text(stringResource(R.string.welcome), textAlign = TextAlign.Center,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Button(onClick = { selectGoogle(LoginTarget.First) },
                                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                                Text(stringResource(R.string.continue_google))
                            }
                            TextButton(onClick = { selectGoogle(LoginTarget.Picker) }) {
                                Text(stringResource(R.string.choose_another))
                            }
                            TextButton(onClick = { page = "settings" }) { Text(stringResource(R.string.settings)) }
                        }
                    } else {
                        Column(Modifier.fillMaxSize()) {
                            OutlinedTextField(query, { query = it }, singleLine = true,
                                label = { Text(stringResource(R.string.search)) }, modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                                shape = MaterialTheme.shapes.large)
                            Row(Modifier.padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                                Box {
                                    TextButton(onClick = { folderMenu = true }) { Text(folderTitle(scope, labels)) }
                                    DropdownMenu(folderMenu, { folderMenu = false }) {
                                        (listOf("INBOX","ALL","TRASH","SENT") + labels.filter { it.optString("type") == "user" }
                                            .map { it.getString("id") }).distinct().forEach { folder ->
                                            DropdownMenuItem({ Text(folderTitle(folder, labels)) }, { scope = folder; folderMenu = false })
                                        }
                                    }
                                }
                                TextButton(onClick = { page = "drafts" }) { Text(stringResource(R.string.drafts)) }
                                Spacer(Modifier.weight(1f))
                                TextButton(onClick = {
                                    syncing = true
                                    MailSync.enqueue(this@MainActivity, selected)
                                    lifecycleScope.launch { delay(800); syncing = false }
                                }) { Text(stringResource(R.string.refresh)) }
                            }
                            if (syncing) LinearProgressIndicator(Modifier.fillMaxWidth())
                            if (focused != null && query.isNotBlank()) {
                                TextButton(onClick = {
                                    val term = query
                                    val account = focused
                                    val tokenPage = remotePage
                                    perform {
                                        val result = mail.serial(account.id) {
                                            mail.call("search", "account" to account.id, "token" to mail.token(account),
                                                "query" to term, "page" to tokenPage) as JSONObject
                                        }
                                        if (query == term && selected == account.id) {
                                            val loaded = result.array("items").objects().map { MailRow(account.id, it.getJSONObject("message")) }
                                            remoteRows = if (tokenPage.isBlank()) loaded else remoteRows.orEmpty() + loaded
                                            remotePage = result.optString("next")
                                        }
                                    }
                                }, enabled = remoteRows == null || remotePage.isNotBlank()) {
                                    Text(stringResource(if (remoteRows == null) R.string.search_gmail else R.string.more))
                                }
                            }
                            val visible = remoteRows ?: rows
                            if (visible.isEmpty()) Text(stringResource(R.string.empty_mail), Modifier.padding(24.dp),
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                            LazyColumn(contentPadding = PaddingValues(bottom = 92.dp)) {
                                items(visible, key = { "${it.account}/${it.id}" }) { row ->
                                    MessageRow(row, accounts.find { it.id == row.account }?.email.takeIf { selected == null }) {
                                        detail = row; page = "detail"
                                    }
                                }
                                if (remoteRows == null && rows.size >= limit * 60) {
                                    item { TextButton(onClick = { limit++ }) { Text(stringResource(R.string.more)) } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun folderTitle(folder: String, labels: List<JSONObject>): String = when (folder) {
        "INBOX" -> stringResource(R.string.inbox)
        "ALL" -> stringResource(R.string.all_mail)
        "TRASH" -> stringResource(R.string.trash)
        "SENT" -> stringResource(R.string.sent)
        else -> labels.firstOrNull { it.optString("id") == folder }?.optString("name") ?: folder
    }

    @Composable
    private fun MessageRow(row: MailRow, account: String?, open: () -> Unit) {
        val message = row.message
        val sender = message.optString("from").substringBefore('<').trim().ifEmpty { message.optString("from") }
        val unread = "UNREAD" in message.array("labels").strings()
        Row(Modifier.fillMaxWidth().clickable(onClick = open).padding(horizontal = 16.dp, vertical = 13.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
            Box(Modifier.size(42.dp).background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
                contentAlignment = Alignment.Center) {
                Text(sender.trim('"').take(1).uppercase().ifBlank { "•" }, color = MaterialTheme.colorScheme.onPrimaryContainer)
            }
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(sender, Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis,
                        fontWeight = if (unread) FontWeight.Bold else FontWeight.Normal)
                    Text(DateFormat.getDateInstance(DateFormat.SHORT).format(Date(message.optLong("date"))),
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(message.optString("subject").ifBlank { stringResource(R.string.no_subject) }, maxLines = 1,
                    overflow = TextOverflow.Ellipsis, fontWeight = if (unread) FontWeight.SemiBold else FontWeight.Normal)
                val snippet = message.optString("snippet")
                if (snippet.isNotBlank()) Text(snippet, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                if (!account.isNullOrBlank()) Text(account, style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary)
            }
        }
        HorizontalDivider(Modifier.padding(start = 70.dp), color = MaterialTheme.colorScheme.surfaceVariant)
    }

    @OptIn(ExperimentalLayoutApi::class)
    @Composable
    private fun MessagePane(initial: MailRow, accounts: List<MailAccount>, onCompose: (JSONObject) -> Unit,
                            onClose: () -> Unit) {
        val account = accounts.firstOrNull { it.id == initial.account } ?: return
        var message by remember(initial.id) { mutableStateOf(initial.message) }
        var labels by remember { mutableStateOf(emptyList<JSONObject>()) }
        var menu by remember { mutableStateOf(false) }
        var loading by remember { mutableStateOf(false) }
        var retry by remember { mutableIntStateOf(0) }
        var attachment by remember { mutableStateOf<JSONObject?>(null) }
        val save = rememberLauncherForActivityResultCompat(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            val part = attachment
            if (uri != null && part != null) perform {
                val file = mail.serial(account.id) {
                    mail.call("attachment", "account" to account.id, "id" to initial.id,
                        "part" to part.optString("part"), "token" to mail.token(account)) as JSONObject
                }
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val stream = contentResolver.openOutputStream(uri) ?: throw MailFault("storage_failure")
                    stream.use { it.write(android.util.Base64.decode(file.getString("data"), android.util.Base64.DEFAULT)) }
                }
            }
        }
        LaunchedEffect(initial.id, retry) {
            try {
                message = mail.call("message", "account" to account.id, "id" to initial.id).objectOrNull() ?: initial.message
                labels = (mail.call("labels", "account" to account.id) as JSONArray).objects()
                if (!message.has("body") || message.isNull("body")) {
                    loading = true
                    message = mail.serial(account.id) {
                        mail.call("load", "account" to account.id, "id" to initial.id, "token" to mail.token(account)) as JSONObject
                    }
                }
                if ("UNREAD" in message.array("labels").strings()) {
                    mail.queueChange(account.id, initial.id, "modify", remove = listOf("UNREAD"))
                    MailEvents.changed()
                }
                if (labels.isEmpty()) {
                    labels = runCatching {
                        mail.serial(account.id) {
                            (mail.call("refreshLabels", "account" to account.id, "token" to mail.token(account)) as JSONArray).objects()
                        }
                    }.getOrDefault(emptyList())
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { /* The local preview stays visible when the body cannot be loaded. */ }
            finally { loading = false }
        }
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(message.optString("subject").ifBlank { stringResource(R.string.no_subject) }, style = MaterialTheme.typography.headlineSmall)
            Text(message.optString("from"), style = MaterialTheme.typography.titleSmall)
            Text(message.optString("to"), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                OutlinedButton(onClick = { onCompose(replyDraft(message)) }) { Text(stringResource(R.string.reply)) }
                OutlinedButton(onClick = {
                    onCompose(newDraft().apply {
                        put("subject", "Fwd: ${message.optString("subject")}")
                        put("body", "\n\n${message.optString("from")}\n${message.optString("subject")}\n\n" +
                            if (message.isNull("body")) message.optString("snippet") else message.optString("body"))
                    })
                }) { Text(stringResource(R.string.forward)) }
                TextButton(onClick = { perform {
                    mail.queueChange(account.id, initial.id, "modify", remove = listOf("INBOX"))
                    MailEvents.changed(); onClose()
                } }) { Text(stringResource(R.string.archive)) }
                val inTrash = "TRASH" in message.array("labels").strings()
                TextButton(onClick = { perform {
                    mail.queueChange(account.id, initial.id, if (inTrash) "untrash" else "trash")
                    MailEvents.changed(); onClose()
                } }) { Text(stringResource(if (inTrash) R.string.restore else R.string.delete)) }
                Box {
                    TextButton(onClick = { menu = true }) { Text(stringResource(R.string.labels)) }
                    DropdownMenu(menu, { menu = false }) {
                        labels.filter { it.optString("type") == "user" }.forEach { label ->
                            val id = label.getString("id")
                            val has = id in message.array("labels").strings()
                            DropdownMenuItem({ Text((if (has) "✓ " else "") + label.getString("name")) }, {
                                menu = false
                                perform {
                                    mail.queueChange(account.id, initial.id, "modify",
                                        add = if (has) emptyList() else listOf(id), remove = if (has) listOf(id) else emptyList())
                                    message = mail.call("message", "account" to account.id, "id" to initial.id)
                                        .objectOrNull() ?: message
                                    MailEvents.changed()
                                }
                            })
                        }
                        if (labels.none { it.optString("type") == "user" }) {
                            DropdownMenuItem({ Text(stringResource(R.string.no_labels)) }, { menu = false })
                        }
                    }
                }
            }
            HorizontalDivider()
            if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
            SelectionContainer {
                Text(if (message.isNull("body")) message.optString("snippet") else message.optString("body"),
                    style = MaterialTheme.typography.bodyLarge)
            }
            if (message.isNull("body") && !loading) TextButton(onClick = { retry++ }) {
                Text(stringResource(R.string.load_body))
            }
            for (part in message.array("parts").objects()) {
                OutlinedButton(onClick = {
                    attachment = part
                    save.launch(part.getString("filename").substringAfterLast('/').substringAfterLast('\\'))
                }) { Text(stringResource(R.string.save_attachment, part.getString("filename"))) }
            }
        }
    }

    @Composable
    private fun ComposePane(initial: JSONObject, accounts: List<MailAccount>, accountId: String?,
                            onAccount: (String) -> Unit, onDone: () -> Unit) {
        var to by remember(initial) { mutableStateOf(initial.optString("to")) }
        var subject by remember(initial) { mutableStateOf(initial.optString("subject")) }
        var body by remember(initial) { mutableStateOf(initial.optString("body")) }
        var attachments by remember(initial) { mutableStateOf(initial.array("attachments").objects()) }
        var menu by remember { mutableStateOf(false) }
        val hasReply = initial.has("reply") && !initial.isNull("reply")
        fun snapshot() = json("id" to initial.getString("id"), "to" to to, "subject" to subject, "body" to body,
            "reply" to initial.optJSONObject("reply"), "attachments" to JSONArray(attachments))
        val attach = rememberLauncherForActivityResultCompat(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) perform {
                val file = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val mime = contentResolver.getType(uri) ?: "application/octet-stream"
                    val name = contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
                        ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null } ?: "attachment"
                    val max = 16 * 1024 * 1024
                    val declared = contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize } ?: -1
                    if (declared > max) throw MailFault("attachment_too_large")
                    val data = contentResolver.openInputStream(uri)?.use { stream ->
                        val bytes = java.io.ByteArrayOutputStream()
                        val buffer = ByteArray(16 * 1024)
                        while (true) {
                            val count = stream.read(buffer)
                            if (count < 0) break
                            if (bytes.size() + count > max) throw MailFault("attachment_too_large")
                            bytes.write(buffer, 0, count)
                        }
                        bytes.toByteArray()
                    } ?: throw MailFault("storage_failure")
                    val encoded = android.util.Base64.encodeToString(data, android.util.Base64.NO_WRAP)
                    json("filename" to name, "mime" to mime, "data" to encoded)
                }
                if (attachments.size >= 12 || attachments.sumOf { it.getString("data").length.toLong() } +
                    file.getString("data").length > (16L * 1024 * 1024 * 4 / 3)) throw MailFault("attachment_too_large")
                attachments = attachments + file
            }
        }
        suspend fun save(id: String) = mail.serial(id) {
            mail.call("saveDraft", "account" to id, "draft" to snapshot())
        }
        val close: () -> Unit = {
            perform {
                val account = accountId
                if (account != null && (to.isNotBlank() || subject.isNotBlank() || body.isNotBlank() || attachments.isNotEmpty())) save(account)
                onDone()
            }
        }
        BackHandler(onBack = close)
        LaunchedEffect(accountId, to, subject, body, attachments) {
            val account = accountId ?: return@LaunchedEffect
            if (to.isBlank() && subject.isBlank() && body.isBlank() && attachments.isEmpty()) return@LaunchedEffect
            delay(650)
            try { save(account) }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (error: Exception) { screenIssue = issue(error) }
        }
        Column(Modifier.fillMaxSize().imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Box {
                TextButton(onClick = { menu = true }, enabled = !hasReply) {
                    Text(accounts.firstOrNull { it.id == accountId }?.email ?: stringResource(R.string.account))
                }
                DropdownMenu(menu, { menu = false }) {
                    accounts.forEach { account ->
                        DropdownMenuItem({ Text(account.email) }, {
                            val previous = accountId
                            menu = false
                            perform {
                                save(account.id)
                                if (previous != null && previous != account.id) mail.serial(previous) {
                                    mail.call("deleteDraft", "account" to previous, "id" to initial.getString("id"))
                                }
                                onAccount(account.id)
                            }
                        })
                    }
                }
            }
            OutlinedTextField(to, { to = it }, Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.recipient)) }, singleLine = true)
            OutlinedTextField(subject, { subject = it }, Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.subject)) }, singleLine = true)
            OutlinedTextField(body, { body = it }, Modifier.fillMaxWidth().heightIn(min = 185.dp), label = { Text(stringResource(R.string.message)) })
            attachments.forEachIndexed { index, file ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(file.getString("filename"), Modifier.weight(1f))
                    TextButton(onClick = { attachments = attachments.filterIndexed { i, _ -> i != index } }) { Text(stringResource(R.string.remove)) }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    val account = accountId ?: return@Button
                    val payload = snapshot()
                    perform { mail.queueSend(account,payload); onDone(); MailEvents.changed() }
                }, enabled = accountId != null && to.isNotBlank()) { Text(stringResource(R.string.send)) }
                OutlinedButton(onClick = { attach.launch(arrayOf("*/*")) }) { Text(stringResource(R.string.attach)) }
                TextButton(onClick = close) { Text(stringResource(R.string.save_draft)) }
            }
        }
    }

    @Composable
    private fun DraftsPane(account: MailAccount, open: (JSONObject) -> Unit) {
        val event by MailEvents.version.collectAsState()
        var drafts by remember { mutableStateOf(emptyList<JSONObject>()) }
        var jobs by remember { mutableStateOf(emptyList<JSONObject>()) }
        var resolve by remember { mutableStateOf<JSONObject?>(null) }
        LaunchedEffect(event, account.id) {
            drafts = (mail.call("drafts", "account" to account.id) as JSONArray).objects()
            jobs = (mail.call("jobs", "account" to account.id) as JSONArray).objects()
        }
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp)) {
            item { Text(account.email, style = MaterialTheme.typography.titleMedium) }
            if (drafts.isEmpty() && jobs.isEmpty()) item { Text(stringResource(R.string.empty_mail), Modifier.padding(vertical = 16.dp)) }
            items(drafts) { draft ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = { open(draft) }, Modifier.weight(1f)) {
                        Text(draft.optString("subject").ifBlank { stringResource(R.string.no_subject) })
                    }
                    TextButton(onClick = { perform {
                        mail.serial(account.id) { mail.call("deleteDraft", "account" to account.id, "id" to draft.getString("id")) }
                        MailEvents.changed()
                    } }) { Text(stringResource(R.string.delete)) }
                }
            }
            if (jobs.isNotEmpty()) item { Text(stringResource(R.string.outbox), style = MaterialTheme.typography.titleMedium) }
            items(jobs) { job ->
                val state = job.getString("state")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                        Text(job.optString("subject").takeUnless { it in setOf("", "null") } ?: stringResource(R.string.pending_change))
                        Text(stringResource(when (state) {
                            "sending" -> R.string.delivery_uncertain
                            "failed" -> R.string.delivery_failed
                            else -> R.string.queued
                        }), style = MaterialTheme.typography.bodySmall)
                    }
                    if (state != "queued") TextButton(onClick = { resolve = job }) { Text(stringResource(R.string.manage)) }
                }
            }
        }
        resolve?.let { job ->
            AlertDialog(onDismissRequest = { resolve = null }, title = { Text(stringResource(R.string.manage)) },
                text = { Text(stringResource(R.string.resolve_delivery)) }, confirmButton = {
                    if (job.optString("type") == "send") TextButton(onClick = {
                        resolve = null
                        perform {
                            mail.serial(account.id) { mail.call("resolveJob", "account" to account.id,
                                "id" to job.getString("id"), "restore" to true) }
                            MailEvents.changed()
                        }
                    }) { Text(stringResource(R.string.save_draft)) }
                }, dismissButton = {
                    TextButton(onClick = {
                        resolve = null
                        perform {
                            mail.serial(account.id) { mail.call("resolveJob", "account" to account.id, "id" to job.getString("id")) }
                            MailEvents.changed()
                        }
                    }) { Text(stringResource(R.string.remove)) }
                })
        }
    }

    @OptIn(ExperimentalLayoutApi::class)
    @Composable
    private fun SettingsPane(accounts: List<MailAccount>) {
        val event by MailEvents.version.collectAsState()
        var change by remember { mutableIntStateOf(0) }
        var unlink by remember { mutableStateOf<MailAccount?>(null) }
        var ruleAccount by remember { mutableStateOf<MailAccount?>(null) }
        var labelAccount by remember { mutableStateOf<MailAccount?>(null) }
        val context = LocalContext.current
        val settingsState = change + event
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(onClick = { selectGoogle(LoginTarget.Picker) }) { Text(stringResource(R.string.add_google)) }
            SwitchRow(stringResource(R.string.amoled), darkAmoled) { checked ->
                darkAmoled = checked; mail.prefs.edit().putBoolean("amoled", checked).apply()
            }
            SwitchRow(stringResource(R.string.lock_app), remember(settingsState) { appLocked() }) { checked ->
                biometric {
                    mail.prefs.edit().putBoolean("app_lock", checked).apply()
                    updateWindow()
                    accounts.forEach { MailNotifications.cancelAccount(this@MainActivity, it.id) }
                    unlocked = true
                    change++
                }
            }
            SwitchRow(stringResource(R.string.hide_notifications),
                remember(settingsState) { mail.prefs.getBoolean("hide_notifications", true) }) { checked ->
                mail.prefs.edit().putBoolean("hide_notifications", checked).apply()
                accounts.forEach { MailNotifications.cancelAccount(this@MainActivity, it.id) }
                change++
            }
            if (accounts.isNotEmpty()) {
                val manager = getSystemService(android.view.autofill.AutofillManager::class.java)
                val otpStatus by OtpStatus.state.collectAsState()
                var active by remember { mutableStateOf(false) }
                androidx.lifecycle.compose.LifecycleResumeEffect(Unit) {
                    change++
                    active = manager?.hasEnabledAutofillServices() == true
                    onPauseOrDispose { }
                }
                fun openProvider() {
                    val request = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                        android.net.Uri.parse("package:$packageName"))
                    try { startActivity(request) }
                    catch (_: android.content.ActivityNotFoundException) { startActivity(Intent(Settings.ACTION_SETTINGS)) }
                }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(stringResource(R.string.otp_title), style = MaterialTheme.typography.titleLarge)
                        Text(stringResource(R.string.otp_explain), style = MaterialTheme.typography.bodyMedium)
                        if (active) {
                            Text(stringResource(R.string.otp_active), color = MaterialTheme.colorScheme.primary)
                        } else {
                            Text(stringResource(R.string.otp_switch_note), style = MaterialTheme.typography.bodySmall)
                            Button(onClick = ::openProvider) { Text(stringResource(R.string.system_autofill)) }
                        }
                        HorizontalDivider()
                        for (item in accounts) {
                            SwitchRow(item.email, remember(item, settingsState) { mail.enabled("otp", item.id) }) { on ->
                                mail.toggle("otp", item.id, on)
                                change++
                                if (on && !active) openProvider()
                            }
                        }
                        Text(stringResource(R.string.otp_chrome), style = MaterialTheme.typography.bodySmall)
                        if (active) Text(stringResource(otpStatus), color = MaterialTheme.colorScheme.primary,
                            style = MaterialTheme.typography.bodyMedium)
                        HorizontalDivider()
                        Text(stringResource(R.string.tile_explain), style = MaterialTheme.typography.bodySmall)
                        OutlinedButton(onClick = { addCodeTile() }) { Text(stringResource(R.string.add_tile)) }
                    }
                }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(stringResource(R.string.notifications), style = MaterialTheme.typography.titleLarge)
                        if (!MailNotifications.available(context)) {
                            Text(stringResource(R.string.notices_off), color = MaterialTheme.colorScheme.error)
                            OutlinedButton(onClick = {
                                startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                    .putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
                            }) { Text(stringResource(R.string.notice_settings)) }
                        }
                        if (Build.VERSION.SDK_INT >= 28 &&
                            getSystemService(android.app.ActivityManager::class.java).isBackgroundRestricted) {
                            Text(stringResource(R.string.background_limited), color = MaterialTheme.colorScheme.error)
                            OutlinedButton(onClick = {
                                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    android.net.Uri.parse("package:$packageName")))
                            }) { Text(stringResource(R.string.app_details)) }
                        }
                        val config = mail.push
                        if (config == null) {
                            Text(stringResource(R.string.push_unconfigured), style = MaterialTheme.typography.bodyMedium)
                            OutlinedButton(onClick = { chooseConfig.launch(arrayOf("application/json", "text/plain")) }) {
                                Text(stringResource(R.string.import_push))
                            }
                        } else Text(stringResource(R.string.relay_set, config.relay))
                    }
                }
            }
            for (account in accounts) {
                HorizontalDivider()
                Text(account.email, style = MaterialTheme.typography.titleMedium)
                val error = remember(account, settingsState) { mail.prefs.getString("sync-error/${account.id}", null) }
                if (error != null) Text(stringResource(R.string.sync_attention), color = MaterialTheme.colorScheme.error)
                val last = mail.prefs.getLong("last-sync/${account.id}", 0)
                if (last > 0) Text(stringResource(R.string.sync_at, DateFormat.getDateTimeInstance(
                    DateFormat.SHORT, DateFormat.SHORT).format(Date(last))), style = MaterialTheme.typography.bodySmall)
                if (mail.pushConfigured()) {
                    val expires = mail.prefs.getLong("watch/${account.id}", 0)
                    val signal = mail.prefs.getLong("last-push/${account.id}", 0)
                    val status = when {
                        mail.enabled("watch-error", account.id) -> R.string.watch_failed
                        expires <= System.currentTimeMillis() -> R.string.watch_off
                        signal == 0L -> R.string.watch_waiting
                        else -> R.string.watch_received
                    }
                    Text(stringResource(status, DateFormat.getTimeInstance().format(Date(signal))),
                        style = MaterialTheme.typography.bodyMedium)
                }
                SwitchRow(stringResource(R.string.notifications), remember(account, settingsState) { mail.enabled("notify", account.id, true) }) {
                    mail.toggle("notify", account.id, it)
                    if (mail.pushConfigured()) MailSync.enqueue(context, account.id)
                    if (it) noticePermission() else MailNotifications.cancelAccount(context, account.id)
                    change++
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (mail.enabled("otp", account.id)) {
                        TextButton(onClick = { ruleAccount = account }) { Text(stringResource(R.string.otp_advanced)) }
                    }
                    TextButton(onClick = { labelAccount = account }) { Text(stringResource(R.string.new_label)) }
                    TextButton(onClick = { selectGoogle(LoginTarget.Account(account.email)) }) { Text(stringResource(R.string.reauthorize)) }
                    TextButton(onClick = { unlink = account }) { Text(stringResource(R.string.unlink)) }
                    if (mail.pushConfigured()) {
                        TextButton(onClick = { perform {
                            val option = GetSignInWithGoogleOption.Builder(checkNotNull(mail.push).client).build()
                            val request = GetCredentialRequest.Builder().addCredentialOption(option).build()
                            val credential = CredentialManager.create(context).getCredential(this@MainActivity, request).credential
                            val google = GoogleIdTokenCredential.createFrom(credential.data)
                            if (!google.id.equals(account.email, true)) throw MailFault("authorization_required")
                            mail.enroll(account, google.idToken)
                            noticePermission()
                            change++
                        } }) { Text(stringResource(R.string.enable_push)) }
                    }
                }
            }
        }
        pendingConfig?.let { config ->
            AlertDialog(onDismissRequest = { pendingConfig = null },
                title = { Text(stringResource(R.string.import_push)) },
                text = { Text(stringResource(R.string.confirm_push, config.project, config.relay)) },
                confirmButton = { TextButton(onClick = {
                    pendingConfig = null
                    perform { mail.configure(config); change++ }
                }) { Text(stringResource(R.string.save)) } },
                dismissButton = { TextButton(onClick = { pendingConfig = null }) { Text(stringResource(R.string.cancel)) } })
        }
        unlink?.let { account ->
            AlertDialog(onDismissRequest = { unlink = null }, title = { Text(stringResource(R.string.unlink)) },
                text = { Text(stringResource(R.string.unlink_confirm, account.email)) },
                confirmButton = { TextButton(onClick = {
                    perform { mail.unlink(account); unlink = null; MailEvents.changed() }
                }) { Text(stringResource(R.string.unlink)) } },
                dismissButton = { TextButton(onClick = { unlink = null }) { Text(stringResource(R.string.cancel)) } })
        }
        ruleAccount?.let { RuleDialog(it, onDismiss = { ruleAccount = null }) }
        labelAccount?.let { account ->
            var name by remember(account.id) { mutableStateOf("") }
            AlertDialog(onDismissRequest = { labelAccount = null }, title = { Text(stringResource(R.string.new_label)) },
                text = { OutlinedTextField(name, { name = it }, singleLine = true) },
                confirmButton = { TextButton(enabled = name.isNotBlank(), onClick = {
                    val value = name.trim()
                    perform {
                        mail.serial(account.id) {
                            mail.call("createLabel", "account" to account.id, "name" to value, "token" to mail.token(account))
                        }
                        labelAccount = null; MailEvents.changed()
                    }
                }) { Text(stringResource(R.string.save)) } })
        }
    }

    @Composable
    private fun RuleDialog(account: MailAccount, onDismiss: () -> Unit) {
        var rules by remember { mutableStateOf(mail.rules()) }
        var sender by remember { mutableStateOf("") }
        var target by remember { mutableStateOf("") }
        var website by remember { mutableStateOf(true) }
        AlertDialog(onDismissRequest = onDismiss, title = { Text(stringResource(R.string.trusted_targets)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(stringResource(R.string.rule_help), style = MaterialTheme.typography.bodySmall)
                    for (rule in rules.filter { it.account == account.id }) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(rule.domain.ifBlank { rule.packageName } + "\n" + rule.sender, Modifier.weight(1f))
                            TextButton(onClick = { rules = rules - rule; mail.saveRules(rules) }) { Text(stringResource(R.string.remove)) }
                        }
                    }
                    SwitchRow(stringResource(R.string.website), website) { website = it; target = "" }
                    OutlinedTextField(target, { target = it }, label = { Text(stringResource(
                        if (website) R.string.domain else R.string.package_name)) }, singleLine = true)
                    OutlinedTextField(sender, { sender = it }, label = { Text(stringResource(R.string.sender)) }, singleLine = true)
                }
            }, confirmButton = {
                TextButton(enabled = sender.contains('@') && target.isNotBlank(), onClick = {
                    val pkg = if (website) CHROME else target.trim()
                    val domain = if (website) exactDomain(target) else ""
                    val cert = signature(this@MainActivity, pkg)
                    val from = sender.trim().lowercase(java.util.Locale.ROOT)
                    val validSender = from.matches(Regex("[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\\.[a-z]{2,}"))
                    if (domain == null || cert == null || (website && cert != CHROME_CERT) ||
                        (!website && pkg in setOf(CHROME, packageName)) || !validSender) {
                        screenIssue = R.string.invalid_target
                    } else {
                        val rule = OtpRule(pkg, cert, domain, from, account.id)
                        rules = rules.filterNot { it.packageName == pkg && it.signature == cert && it.domain == domain } + rule
                        mail.saveRules(rules)
                        sender = ""; target = ""
                    }
                }) { Text(stringResource(R.string.save)) }
            }, dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.back)) } })
    }

    @Composable
    private fun SwitchRow(label: String, value: Boolean, change: (Boolean) -> Unit) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(label, Modifier.weight(1f))
            Switch(value, change)
        }
    }
}

@Composable
private fun <I, O> rememberLauncherForActivityResultCompat(
    contract: androidx.activity.result.contract.ActivityResultContract<I, O>,
    callback: (O) -> Unit,
) = androidx.activity.compose.rememberLauncherForActivityResult(contract, callback)
