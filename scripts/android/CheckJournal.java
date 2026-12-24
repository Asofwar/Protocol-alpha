import io.github.asofwar.protocolalpha.tunnel.NativeBridge;
import java.nio.file.Files;
import java.nio.file.Path;

/** Run with the real Kotlin bridge from the Android AAR and a Linux host build. */
public final class CheckJournal {
    public static void main(String[] args) throws Exception {
        NativeBridge.noteJournal("home", "{\"code\":\"stopped\"}");
        NativeBridge.clearJournal();
        expect(NativeBridge.readJournal(0) == null, "a journal before it was opened");

        Path dir = Files.createTempDirectory("alpha-journal");
        Path file = dir.resolve("journal");
        try {
            NativeBridge.openJournal(file.toString());
            NativeBridge.noteJournal("Дом", "{\"code\":\"start\",\"restored\":true}");
            NativeBridge.noteJournal(null, "{\"code\":\"failed\",\"error\":\"нет профиля\"}");
            NativeBridge.noteJournal("Дом", "not an event");
            String page = NativeBridge.readJournal(0);
            expect(page.contains("\"tunnel\":\"Дом\",\"event\":{\"code\":\"start\",\"restored\":true}"), page);
            expect(page.contains("\"error\":\"нет профиля\"") && page.contains("\"next\":2"), page);
            expect(Files.readAllLines(file).size() == 2, "two lines in the file");
            // A number that makes no sense reads from the start.
            expect(NativeBridge.readJournal(-1).contains("\"seq\":1"), "a negative number");
            NativeBridge.clearJournal();
            expect(NativeBridge.readJournal(0).contains("\"entries\":[]"), "entries after clearing");
            expect(!Files.exists(file), "the file after clearing");
        } finally {
            Files.deleteIfExists(file);
            Files.delete(dir);
        }
        System.out.println("JNI journal: written, read and cleared");
    }

    private static void expect(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError(what);
        }
    }
}
