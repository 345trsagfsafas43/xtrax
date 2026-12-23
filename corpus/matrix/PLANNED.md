# Obfuscator coverage tiers

Disposition of every family in https://github.com/3000IQPlay/obfuscator-list
against xtrax at `984ff1a` + wave-1 rules (fingerprint.json v2, 35 rules).

How to read: **Rule** = a named fingerprint marker exists. **Generic** = the
transforms inventory (string-decoding, control-flow-flattening,
encrypted-strings, anti-decompile, reflection-indirection, identifier-mangling,
custom-classloader, opaque-predicates, junk-dead-blocks, encrypted-entries)
plus decrypt/rewrite/deflatten/dump paths already apply. A family needs no
rule to be *processed* — the rule only names it. Recovery ceilings below are
honest: native/VM/DEX outputs are detected, not devirtualized.

## Tier A — named rule + generic recovery paths (16+2 hypotheticals)
zkm, qprotect, allatori, stringfog, branchlock, skidfuscator, bozar, scuti,
jnic*, radon, dasho, superblaubeere27, alpheratzteam, paramorphism, proguard,
stringer, binscure, colonial, caesium, hsguard, jarshield*, jvmtp*,
skidfuscator-ent, aidsfuscator, xenonguard, cheatbreaker, dprotect, obzcure,
protector4j, classguard, bytecodevm*, codeencryptor, herbst, indy,
jarobfuscator.
(* native/VM: detected; method bodies are not in bytecode — dump sees only
classes actually loaded.)

## Tier B — no rule token; generic paths carry them (mark no rule)
Abonasera (string-only), ClassCloak, Crater, Javari, Ob, Souvenir,
Masxinlingvonta (LLVM IR — loader signal only), Reflow, Retype, Grunt,
GOTO, AckerRun, Bruhfuscator, NeonObf, Obsidian, Sentinel, StarLock,
W-Tap Fuscator, XiaoShadiao, Eskid, Phantom Shield X, Zortfuscator,
zProtect, JObfuscator (source-level), Virbox*, J2CC*, MyJ2C*, Native+*,
Radioegor146*, ObzcureVM*, Ambien (fake-JAR prepend is a zip-level signal —
see Tier C note).

## Tier C — structurally out of scope for the bytecode pipeline
Black (DEX), DexGuard (DEX), CafeVault (crypter shell), Scuti blob packing
(detected as custom-classloader/encrypted-entries; blob XOR not unpacked),
CodeEncryptor+ JVMTI runtime decryption (detected; dump is the recovery path),
Paramorphism fake-directory/duplicate-name tricks (zip handling is
first-wins + reported, never guessed), JBCO/Sandmark (research-era flow
transforms; deflatten refuses cyclic graphs honestly).

## Known ceilings (all tiers)
- Cyclic (loop-shaped) flow flattening: refused by deflatten, decompiled as-is.
- MutableCallSite invokedynamic string decryptors: harvest finds no sites;
  interpreter fails loud; JVM fallback is opt-in (XTRAX_ALLOW_JVM_DECRYPT=1).
- Kuzi-style invokedynamic sugar failing javac: counts as unresolved, named.
- Native transpiler bodies (JNIC/JVMTP/JarShield/BytecodeVM): no bytecode to
  decompile; `dump` recovers only what the runtime loads.
- Whole-family "support" is only claimed per-transform with a synthetic
  fixture + test, never per brand name.

## Wave plan
1. ✅ Fingerprint rules for every family that leaves a name token (v2, 35 rules).
2. Transforms: indy call-obfuscation density detector (InDy-shaped jars),
   fake-archive prepend detection (Ambien RedHerring), duplicate-name
   density already reported by zip plan.
3. Decrypt/rewrite: per-shape synthetic fixtures (long-key, char[], getter)
   pinned in test_decrypt/test_rewrite_audit.
4. Deflatten: cyclic-graph handling only behind a full CFG/verifier proof.
