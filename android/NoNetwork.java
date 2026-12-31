// SPDX-License-Identifier: GPL-2.0-or-later

import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkInfo;
import android.os.Looper;
import android.os.UserHandle;
import android.util.Log;
import android.util.Range;

import java.lang.reflect.Method;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * NoNetwork [+UID|-UID]...: sets or removes the restriction that an app may only use a VPN. Without
 * arguments, it only checks whether this is possible. Executed by app_process, see no_network.c.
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
		Map<Integer, Boolean> changed = new HashMap<>();
		// netd stops at the first unknown range, so pass them one by one
		for (String arg : args) {
			int uid = Integer.parseInt(arg.substring(1));
			boolean restrict = arg.charAt(0) == '+';
			List<Range<Integer>> range = List.of(new Range<>(uid, uid));
			requireVpn.invoke(connectivity, restrict, range);
			// the name identifies the setting, which an empty list removes
			setVpnDefault.invoke(connectivity, TAG + "/" + uid, restrict ? range : List.of());
			changed.put(uid, restrict);
		}
		try {
			notifyApps(changed);
		} catch (RuntimeException e) {
			// the restrictions have been applied nevertheless
			Log.w(TAG, "no-network: failed to notify the apps", e);
		}
	}

	/**
	 * Notifies running apps that use {@code CONNECTIVITY_ACTION}, such as Telegram. The system only sends it
	 * when the network of the phone changes. Network callbacks are called by the system.
	 *
	 * @param changed the UIDs, and whether they are restricted now
	 */
	@SuppressWarnings("deprecation")
	private void notifyApps(Map<Integer, Boolean> changed) {
		NetworkInfo network = connectivity.getActiveNetworkInfo();
		// without a network, the restrictions make no difference to the apps
		if (network == null || !awaitChanges()) {
			return;
		}
		var none = new NetworkInfo(network.getType(), network.getSubtype(), network.getTypeName(), network.getSubtypeName());
		none.setDetailedState(NetworkInfo.DetailedState.DISCONNECTED, null, null);
		changed.forEach((uid, restricted) -> {
			// the same content as in ConnectivityService.makeGeneralIntent()
			var intent = new Intent(ConnectivityManager.CONNECTIVITY_ACTION)
					.addFlags(Intent.FLAG_RECEIVER_REGISTERED_ONLY)
					.putExtra(ConnectivityManager.EXTRA_NETWORK_INFO, restricted ? none : network)
					.putExtra(ConnectivityManager.EXTRA_NETWORK_TYPE, network.getType());
			if (restricted) {
				intent.putExtra(ConnectivityManager.EXTRA_NO_CONNECTIVITY, true);
			}
			String[] packages = context.getPackageManager().getPackagesForUid(uid);
			for (String name : packages != null ? packages : new String[0]) {
				context.sendBroadcastAsUser(intent.setPackage(name), UserHandle.getUserHandleForUid(uid));
			}
		});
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
