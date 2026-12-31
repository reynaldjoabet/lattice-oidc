package com.lattice.oidc.security;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.util.concurrent.CompletableFuture;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import play.inject.ApplicationLifecycle;

/**
 * After a key rotation ({@code lattice.second-factor.previous-encryption-keys} set), re-encrypts
 * the authenticator secrets still under a previous key, in the background at startup. Secrets are
 * also re-encrypted when they're used, so this only finishes the job for accounts that don't sign
 * in.
 */
@Singleton
public final class SecondFactorKeyRotation {

  private static final Logger LOG = LoggerFactory.getLogger(SecondFactorKeyRotation.class);

  @Inject
  public SecondFactorKeyRotation(
      SecretCipher cipher, SecondFactors secondFactors, ApplicationLifecycle lifecycle) {
    if (cipher.previousKeyCount() == 0) {
      return;
    }
    Thread worker =
        Thread.ofVirtual()
            .name("second-factor-key-rotation")
            .start(
                () -> {
                  try {
                    int reencrypted = secondFactors.reencryptAll();
                    LOG.info(
                        "Re-encrypted {} authenticator secrets under key {}",
                        reencrypted,
                        cipher.currentKeyId());
                  } catch (RuntimeException e) {
                    LOG.warn("Re-encrypting authenticator secrets stopped: {}", e.getMessage(), e);
                  }
                });
    lifecycle.addStopHook(
        () ->
            CompletableFuture.runAsync(
                () -> {
                  worker.interrupt();
                  try {
                    worker.join(3_000L);
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                }));
  }
}
