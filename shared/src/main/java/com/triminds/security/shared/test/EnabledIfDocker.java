package com.triminds.security.shared.test;

import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;

import java.io.File;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Method;

/**
 * Conditional execution annotation for integration tests requiring real Docker daemon/Testcontainers.
 * When running in environments without Docker socket (e.g. lightweight CI or restricted sandboxes),
 * the test is safely and cleanly skipped without failing the build.
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@ExtendWith(EnabledIfDocker.DockerAvailableCondition.class)
public @interface EnabledIfDocker {

    class DockerAvailableCondition implements ExecutionCondition {
        @Override
        public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
            if (isDockerAvailable()) {
                return ConditionEvaluationResult.enabled("Docker daemon is reachable for Testcontainers integration testing");
            }
            return ConditionEvaluationResult.disabled("Docker daemon is not available in current environment. Integration test skipped.");
        }

        private static boolean isDockerAvailable() {
            try {
                Class<?> factoryClass = Class.forName("org.testcontainers.DockerClientFactory");
                Method instanceMethod = factoryClass.getMethod("instance");
                Object instance = instanceMethod.invoke(null);
                Method isDockerAvailableMethod = factoryClass.getMethod("isDockerAvailable");
                return (Boolean) isDockerAvailableMethod.invoke(instance);
            } catch (Throwable t) {
                // Fallback check: check standard docker socket
                File socket = new File("/var/run/docker.sock");
                return socket.exists() && socket.canRead();
            }
        }
    }
}
