package com.example.PAI.config;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthFilter;
    private final AuthenticationProvider authenticationProvider;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
            // JWT no necesita CSRF
            .csrf(AbstractHttpConfigurer::disable)

            // CORS centralizado acá, no usar WebMvcConfigurer aparte
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))

            // Sin sesión porque usamos JWT
            .sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
            )

            .authenticationProvider(authenticationProvider)

            .authorizeHttpRequests(auth -> auth

                // Dejar pasar el preflight del navegador
                .requestMatchers(HttpMethod.OPTIONS, "/**")
                .permitAll()

                // Rutas públicas
                .requestMatchers(
                        "/api/auth/**",
                        "/api/usuarios/login",
                        "/api/usuarios/registrar"
                ).permitAll()

                // Solo admin
                .requestMatchers(
                        "/api/admin/**",
                        "/api/categorias/**"
                ).hasRole("ADMIN")

                // Quiz accesible para usuarios y admins
                .requestMatchers("/api/quiz/**")
                .hasAnyRole("USER", "ADMIN")

                .requestMatchers("/api/quizzes/responder/**")
                .hasAnyRole("USER", "ADMIN")

                // Cualquier otra ruta de usuarios requiere autenticación
                .requestMatchers("/api/usuarios/**")
                .authenticated()

                .anyRequest()
                .authenticated()
            )

            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {

        CorsConfiguration config = new CorsConfiguration();

        // Orígenes permitidos: local y Railway
        config.setAllowedOriginPatterns(List.of(
                "http://localhost:3000",
                "http://localhost:3001",
                "https://*.up.railway.app"
        ));

        config.setAllowedMethods(List.of(
                "GET", "POST", "PUT", "DELETE", "OPTIONS"
        ));

        // Aceptar cualquier header para no tener problemas con headers custom del frontend
        config.setAllowedHeaders(List.of("*"));

        config.setExposedHeaders(List.of("Authorization"));

        // Necesario para que el navegador envíe cookies y el header Authorization
        config.setAllowCredentials(true);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);

        return source;
    }
}