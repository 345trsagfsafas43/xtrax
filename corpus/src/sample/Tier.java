package sample;

public enum Tier {
    TRIAL(0, "trial"),
    BASIC(1, "basic"),
    PRO(2, "pro"),
    ENTERPRISE(3, "enterprise");

    private final int level;
    private final String label;

    Tier(int level, String label) {
        this.level = level;
        this.label = label;
    }

    public int level() {
        return level;
    }

    public String label() {
        return label;
    }

    public static Tier fromKey(String key) {
        String k = key == null ? "" : key.toLowerCase();
        switch (k) {
            case "trial":
                return TRIAL;
            case "basic":
                return BASIC;
            case "pro":
            case "professional":
                return PRO;
            case "enterprise":
                return ENTERPRISE;
            default:
                return TRIAL;
        }
    }

    public boolean atLeast(Tier other) {
        return level >= other.level;
    }
}
