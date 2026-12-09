public class KeyHolder {
    static String wrap(String body) {
        String h = "-----BEGIN PRIVATE KEY-----\n" + body;
        return h + "\n-----END PRIVATE KEY-----";
    }
}
