package com.example.bai10.interceptor;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Role-based access control interceptor that validates user permissions
 * before allowing access to protected resources.
 */
@Component
public class RoleInterceptor implements HandlerInterceptor {
    
    private static final Logger logger = LoggerFactory.getLogger(RoleInterceptor.class);
    private static final String ADMIN_ROLE = "ROLE_ADMIN";
    private static final String USER_ROLE = "ROLE_USER";
    private static final String FORBIDDEN_REDIRECT = "/login?forbidden";
    
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        String requestUri = request.getRequestURI();
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        
        logger.debug("Intercepting request to: {}", requestUri);
        
        // Allow anonymous access or unauthenticated requests
        if (authentication == null || authentication instanceof AnonymousAuthenticationToken) {
            return true;
        }
        
        // Check user authorities
        boolean hasAdminRole = hasAuthority(authentication, ADMIN_ROLE);
        boolean hasUserRole = hasAuthority(authentication, USER_ROLE);
        
        // Validate admin access
        if (requestUri.startsWith("/admin") && !hasAdminRole) {
            logger.warn("Access denied to admin area for user: {}", authentication.getName());
            response.sendRedirect(FORBIDDEN_REDIRECT);
            return false;
        }
        
        // Validate user access
        if (requestUri.startsWith("/user") && !hasUserRole) {
            logger.warn("Access denied to user area for user: {}", authentication.getName());
            response.sendRedirect(FORBIDDEN_REDIRECT);
            return false;
        }
        
        return true;
    }
    
    /**
     * Helper method to check if authentication has specific authority
     */
    private boolean hasAuthority(Authentication authentication, String authority) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(authority::equals);
    }
}
