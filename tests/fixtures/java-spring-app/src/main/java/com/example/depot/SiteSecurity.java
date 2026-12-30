package com.example.depot;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
public class SiteSecurity {

    @Bean
    SecurityFilterChain site(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable());
        http.formLogin(Customizer.withDefaults());
        http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/signup", "/login").permitAll()
            .requestMatchers("/actuator/health").permitAll()
            .requestMatchers("/internal/**").permitAll()
            .anyRequest().authenticated());
        return http.build();
    }
}
