public class DbConfig {
    public String connect() {
        String password = System.getenv("APP_DB_PASSWORD");
        return "jdbc:db://host/app?user=app&pw=" + password.length();
    }
}
