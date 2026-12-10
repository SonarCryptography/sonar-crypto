package org.sonarcrypto.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.sonar.orchestrator.build.BuildResult;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.sonarcrypto.utils.cognicrypt.crysl.Ruleset;

class E2ETests extends OrchestratorTests {
  private static final String JAVA_MAVEN_BASIC_PATH = "src/test/resources/Java/Maven/Basic";
  private static final Pattern SENSOR_PATTERN =
      Pattern.compile(
          "Sensor Java(?>AndroidConfiguration|ModuleSecurity)Sensor " + "\\[securityjavafrontend]");
  private static final Pattern UCFG_COUNT_PATTERN =
      Pattern.compile("UCFG Bridge \\[jimple]: [1-9]\\d* UCFGs read from");
  private static final Pattern FOUND_CRYPTO_ERRORS_PATTERN =
      Pattern.compile("Found [1-9]\\d* cryptographic errors");

  /** Runs with the hand-written rules and with the rules merged from ConcernRules. */
  @ParameterizedTest
  @EnumSource(names = {"JCA_BC_JCA", "JCA_BC_JCA_CONCERNS"})
  void java_maven_basic(Ruleset ruleset) {
    final var rulesetName = ruleset.getRulesetName();
    BuildResult result =
        executeMavenBuild(
            new File(JAVA_MAVEN_BASIC_PATH),
            "java-maven-basic-" + rulesetName,
            Map.of("sonar.crypto.ruleset", rulesetName));
    String log = result.getLogs();

    assertThat(log).contains("Using CrySL ruleset '" + rulesetName + "'");

    List<Integer> logIndices = new ArrayList<>();

    if (areSonarPrivatePluginsAvailable()) {
      Matcher sensorMatcher = SENSOR_PATTERN.matcher(log);
      logIndices.add(sensorMatcher.find() ? sensorMatcher.start() : -1);

      logIndices.add(log.indexOf("Sensor UCFG Bridge [ucfgbridge]"));

      Matcher ucfgCountMatcher = UCFG_COUNT_PATTERN.matcher(log);
      logIndices.add(ucfgCountMatcher.find() ? ucfgCountMatcher.start() : -1);

      logIndices.add(log.indexOf("Sensor CogniCryptSensor [crypto]"));
      logIndices.add(log.indexOf("Using Jimple files from bridge output"));
    } else {
      logIndices.add(log.indexOf("Sensor CogniCryptSensor [crypto]"));
      logIndices.add(log.indexOf("No Jimple files found at"));
    }

    final Matcher foundCryptoErrorsMatcher = FOUND_CRYPTO_ERRORS_PATTERN.matcher(log);
    logIndices.add(foundCryptoErrorsMatcher.find() ? foundCryptoErrorsMatcher.start() : -1);

    for (int i = 0; i < logIndices.size() - 1; i++) {
      assertThat(logIndices.get(i)).isLessThan(logIndices.get(i + 1));
    }
  }
}
