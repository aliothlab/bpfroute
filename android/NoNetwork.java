// SPDX-License-Identifier: GPL-2.0-or-later

import android.content.Context;
import android.net.ConnectivityManager;
import android.os.Looper;
import android.util.Log;
import android.util.Range;

import java.util.Collection;
import java.util.List;

/**
 * NoNetwork [+UID|-UID]...: sets or removes the restriction that an app may only use a VPN. Without
 * arguments, it only checks whether this is possible. Executed by app_process, see no_network.c.
 *
 * <p>If there is no VPN for such an app, the system reports that there is no network, and blocks its
 * connections and DNS queries. It uses the same method to block connections without VPN. The method is
 * the interface between the system and its Connectivity module ({@code @SystemApi(client =
 * MODULE_LIBRARIES)}). It is not included in the SDK, and there is no shell command for it.
 */
public final class NoNetwork {
	public static void main(String[] args) {
		try {
			apply(args);
			System.exit(0);
		} catch (ReflectiveOperationException | RuntimeException e) {
			Log.e("bpfroute", "no-network", e);
			System.exit(1);
		}
	}

	private static void apply(String[] args) throws ReflectiveOperationException {
		ConnectivityManager connectivity = connect();
		var require = ConnectivityManager.class.getMethod("setRequireVpnForUids", boolean.class, Collection.class);
		if (args.length == 0) {
			// changes nothing, but throws an exception if the method or the permission is missing
			require.invoke(connectivity, false, List.of());
		}
		// netd stops at the first unknown range, so pass them one by one
		for (String arg : args) {
			int uid = Integer.parseInt(arg.substring(1));
			require.invoke(connectivity, arg.charAt(0) == '+', List.of(new Range<>(uid, uid)));
		}
	}

	/** Waits for the service during boot. */
	@SuppressWarnings("deprecation")
	private static ConnectivityManager connect() throws ReflectiveOperationException {
		Class.forName("android.os.ServiceManager").getMethod("waitForService", String.class)
				.invoke(null, Context.CONNECTIVITY_SERVICE);
		Looper.prepareMainLooper();
		Class<?> thread = Class.forName("android.app.ActivityThread");
		Object main = thread.getMethod("systemMain").invoke(null);
		Context context = (Context) thread.getMethod("getSystemContext").invoke(main);
		return context.getSystemService(ConnectivityManager.class);
	}
}
