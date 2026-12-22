package sample;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntUnaryOperator;

public final class Registry {
    public interface Entry {
        String name();

        int weight();
    }

    private final List<Entry> entries = new ArrayList<>();
    private final IntUnaryOperator scorer;

    public Registry() {
        this(Registry::defaultScore);
    }

    public Registry(IntUnaryOperator scorer) {
        this.scorer = scorer;
        add("alpha", 3);
        add("beta", 7);
        add("gamma", 11);
    }

    private static int defaultScore(int weight) {
        int score = 0;
        for (int i = 0; i < 4; i++) {
            score += Hash.mix(weight + i);
        }
        return score;
    }

    public void add(final String name, final int weight) {
        entries.add(new Entry() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public int weight() {
                return weight;
            }
        });
    }

    public List<String> ranked() {
        List<String> lines = new ArrayList<>();
        for (Entry entry : entries) {
            int score = scorer.applyAsInt(entry.weight());
            String flag = score < 0 ? "neg" : "pos";
            lines.add(entry.name() + ":" + entry.weight() + ":" + flag + ":" + Integer.toHexString(score));
        }
        lines.sort(String::compareTo);
        return lines;
    }

    public int totalWeight() {
        int total = 0;
        try {
            for (Entry entry : entries) {
                total = Math.addExact(total, entry.weight());
            }
        } catch (ArithmeticException e) {
            return Integer.MAX_VALUE;
        } finally {
            if (total < 0) {
                total = 0;
            }
        }
        return total;
    }
}
