package com.example.bai10.config;

import java.io.IOException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Custom authentication success handler that redirects users based on their roles
 * after successful login authentication.
 */
@Component
public class RoleBasedSuccessHandler implements AuthenticationSuccessHandler {
    
    private static final Logger logger = LoggerFactory.getLogger(RoleBasedSuccessHandler.class);
    private static final String ADMIN_ROLE = "ROLE_ADMIN";
    private static final String USER_ROLE = "ROLE_USER";
    private static final String ADMIN_REDIRECT_URL = "/admin";
    private static final String USER_REDIRECT_URL = "/user";
    private static final String FORBIDDEN_REDIRECT_URL = "/login?forbidden";
    
    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                      Authentication authentication) throws IOException {
        
        String username = authentication.getName();
        logger.info("Authentication successful for user: {}", username);
        
        boolean isAdmin = hasRole(authentication, ADMIN_ROLE);
        boolean isUser = hasRole(authentication, USER_ROLE);
        
        // Redirect based on user role priority (admin takes precedence)
        if (isAdmin) {
            logger.info("Redirecting admin user '{}' to admin dashboard", username);
            response.sendRedirect(ADMIN_REDIRECT_URL);
            return;
        }
        
        if (isUser) {
            logger.info("Redirecting regular user '{}' to user dashboard", username);
            response.sendRedirect(USER_REDIRECT_URL);
            return;
        }
        
        // No valid role found - redirect to forbidden page
        logger.warn("User '{}' has no valid roles, redirecting to forbidden page", username);
        response.sendRedirect(FORBIDDEN_REDIRECT_URL);
    }
    
    /**
     * Helper method to check if authentication contains specific role
     */
    private boolean hasRole(Authentication authentication, String role) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(role::equals);
    }
}
