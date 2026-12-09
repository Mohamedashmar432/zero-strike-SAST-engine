

public class PingJob {
    void run(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
