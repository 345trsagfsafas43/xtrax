package sample;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public final class Main {
    private Main() {
    }

    public static void main(String[] args) throws IOException {
        String user = args.length > 0 ? args[0] : "guest";
        String key = args.length > 1 ? args[1] : "";
        if (key.isEmpty()) {
            BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            System.out.print("key> ");
            System.out.flush();
            String line = reader.readLine();
            key = line == null ? "" : line.trim();
        }

        License license = new License(user, key);
        boolean ok = license.verify();
        Tier tier = ok ? Tier.fromKey("pro") : Tier.TRIAL;

        System.out.println("user=" + user);
        System.out.println("license=" + license.describe());
        System.out.println("tier=" + tier.label() + " level=" + tier.level());
        System.out.println("features=" + String.join(",", License.features(ok)));
        System.out.println("encoded=" + Hash.encode(user, 17));
        System.out.println("decoded=" + Hash.decode(Hash.encode(user, 17), 17));

        Registry registry = new Registry();
        for (String line : registry.ranked()) {
            System.out.println("entry=" + line);
        }
        System.out.println("weight=" + registry.totalWeight());
        if (!ok) {
            System.out.println("status=unlicensed");
            return;
        }
        System.out.println("status=ok");
    }
}
