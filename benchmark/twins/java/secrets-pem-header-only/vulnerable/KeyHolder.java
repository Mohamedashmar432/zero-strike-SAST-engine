public class KeyHolder {
    // Obviously fake base64 body, not key material of any real key.
    static final String KEY = "-----BEGIN PRIVATE KEY-----\nFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n-----END PRIVATE KEY-----"; // zs-expect: CWE-321 ZS-SEC-005
}
