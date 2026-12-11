package com.algaworks.algashop.authorizationserver.presentation;

import com.algaworks.algashop.authorizationserver.application.security.SecurityChecks;
import com.algaworks.algashop.authorizationserver.application.user.management.AuthUserManagementApplicationService;
import com.algaworks.algashop.authorizationserver.application.user.management.MyUserUpdateInput;
import com.algaworks.algashop.authorizationserver.application.user.management.PasswordManagementApplicationService;
import com.algaworks.algashop.authorizationserver.application.user.query.AuthUserOutput;
import com.algaworks.algashop.authorizationserver.application.user.query.AuthUserQueryService;
import com.algaworks.algashop.authorizationserver.infrastructure.security.check.SecurityAnnotations;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/users/me")
@RequiredArgsConstructor
public class MyUserController {

    private final SecurityChecks securityChecks;
    private final AuthUserQueryService authUserQueryService;
    private final PasswordManagementApplicationService passwordManagementApplicationService;
    private final AuthUserManagementApplicationService authUserManagementApplicationService;

    @GetMapping
    @SecurityAnnotations.CanAccessOwnProfile
    public AuthUserOutput getMe() {
        return authUserQueryService.findById(securityChecks.getAuthenticatedUserId());
    }

    @PostMapping("/password-change")
    @SecurityAnnotations.CanAccessOwnProfile
    public void requestPasswordChange() {
        passwordManagementApplicationService.requestPasswordChange(securityChecks.getAuthenticatedUserId());
    }

    @PutMapping
    @SecurityAnnotations.CanAccessOwnProfile
    public AuthUserOutput updateProfile(@RequestBody @Valid MyUserUpdateInput input) {
        return authUserManagementApplicationService.update(securityChecks.getAuthenticatedUserId(), input);

    }

    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @SecurityAnnotations.CanDeleteOwnProfile
    public void deleteProfile() {
        authUserManagementApplicationService.delete(securityChecks.getAuthenticatedUserId());
    }
}
