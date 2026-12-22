package sample;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

public final class License {
    private static final String SALT = "bench-salt-2026";
    private final String user;
    private final String key;
    private boolean verified;

    public License(String user, String key) {
        this.user = user == null ? "" : user;
        this.key = key == null ? "" : key;
    }

    public static String expected(String user) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest((SALT + ":" + user).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                sb.append(String.format("%02x", digest[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("digest unavailable", e);
        }
    }

    public boolean verify() {
        if (verified) {
            return true;
        }
        String want = expected(user);
        verified = want.equalsIgnoreCase(key.trim());
        return verified;
    }

    public String describe() {
        return verified ? "licensed to " + user : "unlicensed copy";
    }

    public static List<String> features(boolean licensed) {
        List<String> list = new ArrayList<>();
        list.add("core");
        if (licensed) {
            list.add("profiles");
            list.add("macro-editor");
        } else {
            list.add("trial");
        }
        return list;
    }
}
