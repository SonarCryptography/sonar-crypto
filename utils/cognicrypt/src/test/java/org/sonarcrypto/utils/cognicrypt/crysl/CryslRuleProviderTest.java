package org.sonarcrypto.utils.cognicrypt.crysl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;

import java.io.File;
import java.io.IOException;
import java.util.zip.ZipFile;
import org.junit.jupiter.api.Test;

class CryslRuleProviderTest {

  @Test
  void testRulesFound() throws Exception {
    var provider = new CryslRuleProvider();
    var rulesetPaths = provider.extractRulesetToTempDir(Ruleset.BC);
    var myZip = new File(rulesetPaths.rulesetZip().toUri());
    assertThat(myZip).exists().isFile();

    try (var zip = new ZipFile(myZip)) {
      var dirEntry = zip.getEntry("BouncyCastle");
      assertThat(dirEntry.isDirectory()).isTrue();

      var entry = zip.getEntry("BouncyCastle/RSAEngine.crysl");
      assertThat(entry).as("File should exist").isNotNull();
    }

    assertThat(rulesetPaths.dependencyClasspath())
        .as("BC ruleset should include bcprov-jdk18on on the classpath")
        .contains("bcprov-jdk18on");
  }

  @Test
  void testDependenciesExtracted() throws Exception {
    var provider = new CryslRuleProvider();

    // BC-JCA also depends on bcprov-jdk18on
    assertThat(provider.extractRulesetToTempDir(Ruleset.BC_JCA).dependencyClasspath())
        .contains("bcprov-jdk18on");

    // Tink depends on tink.jar
    assertThat(provider.extractRulesetToTempDir(Ruleset.TINK).dependencyClasspath())
        .contains("tink");

    // JCA only has javax.servlet-api as `provided` — no JARs should be copied
    assertThat(provider.extractRulesetToTempDir(Ruleset.JCA).dependencyClasspath())
        .as("JCA ruleset has no compile-scoped library deps")
        .isEmpty();

    // The rulesets merged from ConcernRules have the same library deps as the hand-written ones
    assertThat(provider.extractRulesetToTempDir(Ruleset.JCA_CONCERNS).dependencyClasspath())
        .isEmpty();
    final var concerns = provider.extractRulesetToTempDir(Ruleset.JCA_BC_JCA_CONCERNS);
    assertThat(concerns.dependencyClasspath()).contains("bcprov-jdk18on");
    try (var zip = new ZipFile(concerns.rulesetZip().toFile())) {
      assertThat(zip.getEntry("JCA-BouncyCastle-JCA-Concerns/KeyAgreement.crysl")).isNotNull();
    }
  }

  @Test
  void testDuplicateMatchingRulesetsStillExtract() throws Exception {
    var provider = new CryslRuleProvider();

    var rulesetPaths = provider.extractRulesetToTempDir(Ruleset.BC);

    assertThat(new File(rulesetPaths.rulesetZip().toUri())).exists();
    assertThat(rulesetPaths.dependencyClasspath()).contains("bcprov-jdk18on");
  }

  @Test
  void testRuleNotFound() {
    var provider = new CryslRuleProvider();
    assertThatThrownBy(
            () -> {
              // The code that should crash
              provider.extractRulesetToTempDir("non_existing_rule_name");
            })
        .isInstanceOf(IOException.class);
  }
}
