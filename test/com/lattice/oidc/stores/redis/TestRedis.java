package com.lattice.oidc.stores.redis;

import java.util.Map;
import java.util.UUID;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;

/**
 * A real Redis for the Redis store tests: one Valkey container per test JVM (Testcontainers), the
 * image deploy/compose/compose.yaml runs. Each caller of {@link #settings} gets its own key prefix,
 * so test classes never see each other's keys. Needs a running Docker; Testcontainers removes the
 * container when the JVM exits ({@code Test / fork := true} in build.sbt gives each test run its
 * own JVM).
 */
public final class TestRedis {

  /** The image deploy/compose/compose.yaml runs, pinned by tag and digest; change both together. */
  private static final String IMAGE =
      "valkey/valkey:9.2.2-alpine@sha256:63acba13b60aa26caba528dd1db935fc635607daf043cd49f76162187059784c";

  private static GenericContainer<?> server;

  private TestRedis() {}

  private static synchronized GenericContainer<?> server() {
    if (server == null) {
      if (!DockerClientFactory.instance().isDockerAvailable()) {
        throw new IllegalStateException(
            "The Redis store tests need Docker, and no Docker daemon answered. Start Docker.");
      }
      GenericContainer<?> container =
          new GenericContainer<>(IMAGE)
              .withExposedPorts(6379)
              .waitingFor(Wait.forLogMessage(".*Ready to accept connections.*", 1));
      container.start();
      server = container;
    }
    return server;
  }

  /** Lattice's configuration for using Redis, with a key prefix of its own. */
  public static Map<String, Object> settings() {
    GenericContainer<?> server = server();
    return Map.of(
        "lattice.short-lived-state",
        "redis",
        "lattice.cache.type",
        "redis",
        "lattice.redis.url",
        "redis://" + server.getHost() + ":" + server.getMappedPort(6379),
        "lattice.redis.key-prefix",
        "test-" + UUID.randomUUID() + ":");
  }
}
