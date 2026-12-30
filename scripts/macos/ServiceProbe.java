import io.github.asofwar.protocolalpha.desktop.Backoff;
import io.github.asofwar.protocolalpha.desktop.ServiceClient;
import io.github.asofwar.protocolalpha.desktop.ServiceStatus;
import kotlinx.coroutines.CoroutineScopeKt;
import kotlinx.coroutines.Dispatchers;

/** Check the same connection state that opens the profile screen in Main.kt. */
final class ServiceProbe {
    public static void main(String[] args) throws Exception {
        var scope = CoroutineScopeKt.CoroutineScope(Dispatchers.getIO());
        var connector = ServiceClient.Companion.connectorForThisOs(System.getProperty("os.name"));
        try (var client = new ServiceClient(connector, scope, Backoff::new)) {
            for (int i = 0; i < 100; i++) {
                var status = client.getStatus().getValue();
                if (status instanceof ServiceStatus.Connected connected) {
                    if (!args[0].equals(connected.getVersion())) {
                        throw new AssertionError("Unexpected service version: " + connected.getVersion());
                    }
                    System.out.println("Installed ServiceClient connected on both channels to " + args[0]);
                    return;
                }
                Thread.sleep(100);
            }
            throw new AssertionError("Service unavailable: " + client.getStatus().getValue());
        } finally {
            CoroutineScopeKt.cancel(scope, null);
        }
    }
}
