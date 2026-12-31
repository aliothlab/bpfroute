// SPDX-License-Identifier: GPL-2.0-or-later

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkInfo;
import android.os.Looper;
import android.os.UserHandle;
import android.util.Log;
import android.util.Range;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * NoNetwork [+RANGE|-RANGE]...: sets or removes the restriction that the apps with these UIDs may only
 * use a VPN. RANGE is UID or UID-UID. Without arguments, it only checks whether this is possible. Executed
 * by app_process, see no_network.c.
 *
 * <p>As there is no VPN for such an app, the system blocks its connections and DNS queries, and reports
 * that it has no network. This takes two methods, which the system uses for its own VPN settings:
 *
 * <ul>
 *   <li>{@code setRequireVpnForUids()} blocks the app. By itself, the network of the phone remains the
 *       default network of the app, in the state {@code BLOCKED}, which many apps consider to be
 *       connected.
 *   <li>{@code setVpnDefaultForUids()} only allows a VPN as the default network.
 * </ul>
 *
 * <p>They are the interface between the system and its Connectivity module ({@code @SystemApi(client =
 * MODULE_LIBRARIES)}). They are not included in the SDK, and there is no shell command for them.
 */
public final class NoNetwork {
	private static final String TAG = "bpfroute";
	/** {@code UserHandle.PER_USER_RANGE} */
	private static final int PER_USER = 100000;

	private final Context context;
	private final ConnectivityManager connectivity;
	private final Method requireVpn;
	private final Method setVpnDefault;

	private NoNetwork(Context context) throws ReflectiveOperationException {
		this.context = context;
		connectivity = context.getSystemService(ConnectivityManager.class);
		requireVpn = ConnectivityManager.class.getMethod("setRequireVpnForUids", boolean.class, Collection.class);
		setVpnDefault = ConnectivityManager.class.getMethod("setVpnDefaultForUids", String.class, Collection.class);
	}

	public static void main(String[] args) {
		try {
			new NoNetwork(systemContext()).apply(args);
			System.exit(0);
		} catch (ReflectiveOperationException | RuntimeException e) {
			Log.e(TAG, "no-network", e);
			System.exit(1);
		}
	}

	private void apply(String[] args) throws ReflectiveOperationException {
		if (args.length == 0) {
			// changes nothing, but throws an exception if a method or the permission is missing
			requireVpn.invoke(connectivity, false, List.of());
			setVpnDefault.invoke(connectivity, TAG, List.of());
			return;
		}
		var changes = new ArrayList<Change>();
		// netd stops at the first unknown range, so pass them one by one
		for (String arg : args) {
			String name = arg.substring(1);
			var change = new Change(arg.charAt(0) == '+', parseRange(name));
			List<Range<Integer>> range = List.of(change.uids);
			requireVpn.invoke(connectivity, change.restrict, range);
			// the name identifies the setting, which an empty list removes
			setVpnDefault.invoke(connectivity, TAG + "/" + name, change.restrict ? range : List.of());
			changes.add(change);
		}
		try {
			notifyApps(changes);
		} catch (ReflectiveOperationException | RuntimeException e) {
			// the restrictions have been applied nevertheless
			Log.w(TAG, "no-network: failed to notify the apps", e);
		}
	}

	private record Change(boolean restrict, Range<Integer> uids) {
	}

	private static Range<Integer> parseRange(String text) {
		String[] ends = text.split("-");
		return new Range<>(Integer.valueOf(ends[0]), Integer.valueOf(ends[ends.length - 1]));
	}

	/**
	 * Returns whether a UID is restricted now, or null if nothing has changed for it. This includes a UID
	 * that is added in a new range before its old range is removed.
	 */
	private static Boolean changeOf(int uid, List<Change> changes) {
		Boolean restricted = null;
		for (Change change : changes) {
			if (change.uids.contains(uid)) {
				restricted = change.restrict || restricted == null ? change.restrict : null;
			}
		}
		return restricted;
	}

	/** Returns the installed apps of all users in these ranges. */
	private List<ApplicationInfo> installedApps(List<Change> changes) throws ReflectiveOperationException {
		PackageManager packages = context.getPackageManager();
		Method installed = PackageManager.class.getMethod("getInstalledApplicationsAsUser", int.class, int.class);
		Set<Integer> users = new HashSet<>();
		for (Change change : changes) {
			users.add(change.uids.getLower() / PER_USER);
		}
		var apps = new ArrayList<ApplicationInfo>();
		for (int user : users) {
			for (Object app : (List<?>) installed.invoke(packages, 0, user)) {
				apps.add((ApplicationInfo) app);
			}
		}
		return apps;
	}

	/**
	 * Notifies running apps that use {@code CONNECTIVITY_ACTION}, such as Telegram. The system only sends it
	 * when the network of the phone changes. Network callbacks are called by the system.
	 */
	@SuppressWarnings("deprecation")
	private void notifyApps(List<Change> changes) throws ReflectiveOperationException {
		NetworkInfo network = connectivity.getActiveNetworkInfo();
		// without a network, the restrictions make no difference to the apps
		if (network == null || !awaitChanges()) {
			return;
		}
		var none = new NetworkInfo(network.getType(), network.getSubtype(), network.getTypeName(), network.getSubtypeName());
		none.setDetailedState(NetworkInfo.DetailedState.DISCONNECTED, null, null);
		for (ApplicationInfo app : installedApps(changes)) {
			Boolean restricted = changeOf(app.uid, changes);
			if (restricted == null) {
				continue;
			}
			// the same content as in ConnectivityService.makeGeneralIntent()
			var intent = new Intent(ConnectivityManager.CONNECTIVITY_ACTION)
					.addFlags(Intent.FLAG_RECEIVER_REGISTERED_ONLY)
					.putExtra(ConnectivityManager.EXTRA_NETWORK_INFO, restricted ? none : network)
					.putExtra(ConnectivityManager.EXTRA_NETWORK_TYPE, network.getType())
					.setPackage(app.packageName);
			if (restricted) {
				intent.putExtra(ConnectivityManager.EXTRA_NO_CONNECTIVITY, true);
			}
			context.sendBroadcastAsUser(intent, UserHandle.getUserHandleForUid(app.uid));
		}
	}

	/**
	 * The restrictions are applied asynchronously and in order, so they are in effect when a callback
	 * registered afterwards is called. Returns false if the network has been lost in the meantime.
	 */
	private boolean awaitChanges() {
		var called = new CountDownLatch(1);
		connectivity.registerDefaultNetworkCallback(new ConnectivityManager.NetworkCallback() {
			@Override
			public void onAvailable(Network network) {
				called.countDown();
			}
		});
		try {
			return called.await(5, TimeUnit.SECONDS);
		} catch (InterruptedException e) {
			return false;
		}
	}

	/** Waits for ConnectivityService during boot. */
	@SuppressWarnings("deprecation")
	private static Context systemContext() throws ReflectiveOperationException {
		Class.forName("android.os.ServiceManager").getMethod("waitForService", String.class)
				.invoke(null, Context.CONNECTIVITY_SERVICE);
		Looper.prepareMainLooper();
		Class<?> thread = Class.forName("android.app.ActivityThread");
		Object main = thread.getMethod("systemMain").invoke(null);
		return (Context) thread.getMethod("getSystemContext").invoke(main);
	}
}
