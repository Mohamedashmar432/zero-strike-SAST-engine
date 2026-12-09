import java.io.InputStream;
import java.net.URI;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.slf4j.Logger;

public class Unzip {
    private static final Logger log = null;

    public void list(InputStream in) throws Exception {
        ZipInputStream zis = new ZipInputStream(in);
        ZipEntry entry = zis.getNextEntry();
        while (entry != null) {
            log.debug(entry.getName());
            System.out.println(entry.getName());
            URI u = new URI(entry.getName());
            entry = zis.getNextEntry();
        }
    }
}
