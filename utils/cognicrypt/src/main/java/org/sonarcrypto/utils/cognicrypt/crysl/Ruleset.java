package org.sonarcrypto.utils.cognicrypt.crysl;

import java.util.Arrays;
import java.util.stream.Collectors;
import org.jspecify.annotations.NullMarked;

@NullMarked
public enum Ruleset {

  /** Bouncy Castle with its own API */
  BC("bc"),

  /** Bouncy Castle for JCA */
  BC_JCA("bc-jca"),

  /** JCA */
  JCA("jca"),

  /** JCA with Bouncy Castle for JCA */
  JCA_BC_JCA("jca-bc-jca"),

  /** Google Tink with its own API */
  TINK("tink"),

  /** JCA, merged from the concern sources in Crypto-API-Rules/ConcernRules */
  JCA_CONCERNS("jca-concerns"),

  /** JCA with Bouncy Castle for JCA, merged from the concern sources in ConcernRules */
  JCA_BC_JCA_CONCERNS("jca-bc-jca-concerns");

  private final String rulesetName;

  Ruleset(String rulesetName) {
    this.rulesetName = rulesetName;
  }

  /** Gets the ruleset name. */
  public String getRulesetName() {
    return rulesetName;
  }

  /**
   * Gets the ruleset with the given name.
   *
   * @throws IllegalArgumentException No ruleset has this name.
   */
  public static Ruleset fromName(String rulesetName) {
    return Arrays.stream(values())
        .filter(ruleset -> ruleset.rulesetName.equals(rulesetName))
        .findFirst()
        .orElseThrow(
            () ->
                new IllegalArgumentException(
                    String.format(
                        "Unknown CrySL ruleset '%s'. Valid rulesets: %s",
                        rulesetName,
                        Arrays.stream(values())
                            .map(Ruleset::getRulesetName)
                            .collect(Collectors.joining(", ")))));
  }
}
