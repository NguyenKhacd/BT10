package com.example.bai10.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import com.example.bai10.interceptor.RoleInterceptor;

/**
 * Web MVC configuration that registers custom interceptors
 * for role-based access control.
 */
@Configuration
public class WebMvcConfig implements WebMvcConfigurer {
    
    private static final Logger logger = LoggerFactory.getLogger(WebMvcConfig.class);
    private final RoleInterceptor roleInterceptor;
    
    /**
     * Constructor injection for RoleInterceptor dependency
     */
    public WebMvcConfig(RoleInterceptor roleInterceptor) {
        this.roleInterceptor = roleInterceptor;
        logger.info("WebMvcConfig initialized with RoleInterceptor");
    }
    
    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        logger.info("Registering RoleInterceptor for protected paths");
        
        registry.addInterceptor(roleInterceptor)
                .addPathPatterns("/admin/**", "/user/**")
                .excludePathPatterns("/login", "/logout", "/error", "/css/**", "/js/**", "/images/**");
        
        logger.debug("RoleInterceptor registered for paths: /admin/**, /user/**");
    }
}
