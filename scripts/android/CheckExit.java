import io.github.asofwar.protocolalpha.tunnel.NativeBridge;

/** Run with the real Kotlin bridge from the Android AAR and a Linux host build. */
public final class CheckExit {
    public static void main(String[] args) {
        for (long handle : new long[]{0, Long.MAX_VALUE}) {
            for (int family : new int[]{4, 6, -1, 0, 12}) {
                if (NativeBridge.checkExit(handle, family) != null) {
                    throw new AssertionError("Unexpected reply for family " + family);
                }
            }
        }
        System.out.println("JNI checkExit: 10 requests refused, no profile opened");
    }
}
