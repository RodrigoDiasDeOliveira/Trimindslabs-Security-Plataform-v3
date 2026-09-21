package com.triminds.security.shared.domain;

import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Functional monadic container for domain execution outcomes.
 */
public final class Result<T, E> {
    private final T value;
    private final E error;
    private final boolean isSuccess;

    private Result(T value, E error, boolean isSuccess) {
        this.value = value;
        this.error = error;
        this.isSuccess = isSuccess;
    }

    public static <T, E> Result<T, E> success(T value) {
        Objects.requireNonNull(value, "Success value cannot be null");
        return new Result<>(value, null, true);
    }

    public static <E> Result<Void, E> success() {
        return new Result<>(null, null, true);
    }

    public static <T, E> Result<T, E> failure(E error) {
        Objects.requireNonNull(error, "Error cannot be null");
        return new Result<>(null, error, false);
    }

    public boolean isSuccess() {
        return isSuccess;
    }

    public boolean isFailure() {
        return !isSuccess;
    }

    public Optional<T> getValue() {
        return Optional.ofNullable(value);
    }

    public Optional<E> getError() {
        return Optional.ofNullable(error);
    }

    public <U> Result<U, E> map(Function<? super T, ? extends U> mapper) {
        if (isSuccess) {
            return Result.success(mapper.apply(value));
        }
        return Result.failure(error);
    }

    public Result<T, E> ifSuccess(Consumer<? super T> action) {
        if (isSuccess) {
            action.accept(value);
        }
        return this;
    }

    public Result<T, E> ifFailure(Consumer<? super E> action) {
        if (!isSuccess) {
            action.accept(error);
        }
        return this;
    }

    public T orElseThrow() {
        if (isSuccess) {
            return value;
        }
        throw new IllegalStateException("Attempted to read failure result: " + error);
    }
}
