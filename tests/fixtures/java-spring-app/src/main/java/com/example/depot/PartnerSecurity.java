package com.example.depot;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class PartnerSecurity {

    @Bean
    @Order(1)
    SecurityFilterChain partner(HttpSecurity http) throws Exception {
        http.securityMatcher("/partner/**");
        http.csrf(csrf -> csrf.disable());
        http.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        http.oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()));
        http.authorizeHttpRequests(auth -> auth.anyRequest().hasAuthority("SCOPE_orders"));
        return http.build();
    }
}
