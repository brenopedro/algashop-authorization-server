package com.algaworks.algashop.authorizationserver.domain.model.user;

import com.algaworks.algashop.authorizationserver.domain.model.AbstractAuditableAggregateRoot;
import com.algaworks.algashop.authorizationserver.domain.model.DomainException;
import com.algaworks.algashop.authorizationserver.domain.model.IdGenerator;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.apache.logging.log4j.util.Strings;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "auth_user")
@Getter
@EqualsAndHashCode(callSuper = false)
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class AuthUser extends AbstractAuditableAggregateRoot<AuthUser> {

    @Id
    @EqualsAndHashCode.Include
    private UUID id;

    private String email;
    private String password;
    private String name;
    private boolean enabled;
    private boolean emailVerified;

    private String verificationToken;
    private OffsetDateTime verificationTokenExpirationDate;

    @Enumerated(EnumType.STRING)
    private  AuthUserType type;


    public static AuthUser brandNew(String email, String name, AuthUserType type,
                                    AuthUserPasswordManager passwordManager) {

        AuthUser authUser = new AuthUser();
        authUser.setId(IdGenerator.generateTimeBasedUUID());
        authUser.setEmail(email);
        authUser.setName(name);
        authUser.setType(type);
        authUser.setPassword(passwordManager.encrypt(passwordManager.generates()));
        authUser.setEnabled(true);
        authUser.setEmailVerified(false);

        return authUser;
    }

    public String generateVerificationToken(Duration expiresIn, VerificationTokenHasher hasher) {
        String plainToken = hasher.generate();
        this.verificationToken = hasher.hash(plainToken);
        this.verificationTokenExpirationDate = OffsetDateTime.now().plus(expiresIn);
        return plainToken;
    }

    public void changePasswordWithToken(String plainToken,
                                        String plainPassword,
                                        AuthUserPasswordManager passwordManager,
                                        VerificationTokenHasher hasher) {
        verifyToken(plainToken, hasher);
        setPassword(passwordManager.encrypt(plainPassword));
        clearVerificationToken();
        if (!isEmailVerified()) setEmailVerified(true);
    }


    public boolean isDisabled() {
        return !isEmailVerified() || !isEnabled();
    }

    public void anonymize() {
        this.setName("Anonymized User");
        this.setEmail("anonymized-" + this.id + "@deleted.local");
        this.setEnabled(false);
    }

    public void setName(String name) {
        if (Strings.isBlank(name))
            throw new IllegalArgumentException("Name cannot be blank");
        this.name = name;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public void setType(AuthUserType type) {
        Objects.requireNonNull(type);
        if (this.type == AuthUserType.CUSTOMER) throw new DomainException("Cannot change type of a customer user");
        this.type = type;
    }

    private void setId(UUID id) {
        Objects.requireNonNull(id);
        this.id = id;
    }

    private void setPassword(String password) {
        if (Strings.isBlank(password))
            throw new IllegalArgumentException("Password cannot be blank");
        this.password = password;
    }

    private void setEmail(String email) {
        if (Strings.isBlank(email))
            throw new IllegalArgumentException("Email cannot be blank");
        this.email = email;
    }

    private void setEmailVerified(boolean emailVerified) {
        this.emailVerified = emailVerified;
    }

    private void clearVerificationToken() {
        this.verificationToken = null;
        this.verificationTokenExpirationDate = null;

    }

    private void verifyToken(String plainToken, VerificationTokenHasher hasher) {
        if (!hasher.isEqual(this.verificationToken, plainToken))
            throw new IllegalArgumentException("Invalid token");

        if (isTokenExpired())
            throw new IllegalStateException("Token has expired");

    }

    private boolean isTokenExpired() {
        if (verificationTokenExpirationDate == null)
            return true;
        return OffsetDateTime.now().isAfter(this.verificationTokenExpirationDate);
    }
}
