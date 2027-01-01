// SPDX-License-Identifier: GPL-2.0-or-later
package io.github.aliothlab.approuting.ui

import android.app.Activity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarData
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxDefaults
import androidx.compose.material3.SwipeToDismissBoxState
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLocale
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import io.github.aliothlab.approuting.data.Store
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first

@Composable
fun rememberUi(store: Store): Ui {
	val scope = rememberCoroutineScope()
	val view = LocalView.current
	val resources = LocalResources.current
	val stack = rememberSaveable { mutableStateOf(listOf<Page>(Page.Home)) }
	val overlay = rememberSaveable { mutableStateOf<Overlay?>(null) }
	val leaving = remember { mutableStateOf<CompletableDeferred<Boolean>?>(null) }
	val lifecycle = LocalLifecycleOwner.current.lifecycle
	val window = LocalWindowInfo.current
	val answers = remember { Channel<Boolean>(Channel.CONFLATED) }
	val question = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { answers.trySend(it.resultCode == Activity.RESULT_OK) }
	val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { answers.trySend(it) }
	return remember(resources) {
		Ui(
			store, scope, SnackbarHostState(), view, resources, stack, overlay, leaving,
			ask = {
				question.launch(it)
				answers.receive()
			},
			request = {
				permission.launch(it)
				answers.receive()
			},
			visit = {
				// Until then, the animation of the system would include the window of a sheet.
				snapshotFlow { window.isWindowFocused }.first { focused -> focused }
				view.context.startActivity(it)
				lifecycle.currentStateFlow.first { state -> state != Lifecycle.State.RESUMED }
				lifecycle.currentStateFlow.first { state -> state == Lifecycle.State.RESUMED }
			},
		)
	}
}

@Composable
fun Root(ui: Ui, icons: Icons) = Theme {
	val store = ui.store
	val watching = ui.stack.any { it == Page.Activity }

	// Only active while the app is visible.
	val lifecycle = LocalLifecycleOwner.current.lifecycle
	LaunchedEffect(store.mode, store.round) { lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { store.follow() } }
	LaunchedEffect(LocalLocale.current) { lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { store.loadApps() } }
	if (watching) LaunchedEffect(store.mode, store.round) { lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) { store.watch() } }

	val removed = ui.stack.any { page -> page.uid?.let(store::removed) == true }
	LaunchedEffect(removed) { ui.closeRemoved() }

	CompositionLocalProvider(LocalIcons provides icons) {
		Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.surfaceContainer) {
			Pages(ui.stack, ui::back) { page ->
				when (page) {
					Page.Home -> HomePage(ui)
					Page.Apps -> AppsPage(ui)
					Page.Activity -> ActivityPage(ui)
					is Page.AppActivity -> AppActivityPage(ui, page.uid)
					is Page.HostActivity -> HostActivityPage(ui, page.uid, page.host, page.outcome, page.source)
					is Page.CurrentRules -> RulesPage(ui, page.hit)
					is Page.ServerForm -> ServerPage(ui, page.paste)
					Page.Settings -> SettingsPage(ui)
					Page.Licenses -> LicensesPage(ui)
					is Page.License -> LicensePage(ui, page.library)
				}
			}
			Box(Modifier.fillMaxSize().safeDrawingPadding(), Alignment.BottomCenter) { SnackbarHost(ui.snacks, Modifier.widthIn(max = MAX_WIDTH)) { Snack(it) } }
			Overlays(ui)
		}
	}
}

/** Can be dismissed by swiping in either direction. */
@Composable
private fun Snack(data: SnackbarData) {
	val threshold = SwipeToDismissBoxDefaults.positionalThreshold
	val state = remember(data) { SwipeToDismissBoxState(SwipeToDismissBoxValue.Settled, threshold) }
	SwipeToDismissBox(state, {}, onDismiss = { data.dismiss() }) { Snackbar(data) }
}
