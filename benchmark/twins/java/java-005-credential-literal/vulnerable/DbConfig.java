public class DbConfig {
    public String connect() {
        String password = "example-not-a-real-pw"; // zs-expect: CWE-798
        return "jdbc:db://host/app?user=app&pw=" + password.length();
    }
}
