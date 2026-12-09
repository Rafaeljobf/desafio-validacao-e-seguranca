package com.devsuperior.bds04.controllers;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Emite o token JWT no endpoint /oauth2/token, com o fluxo
 * Resource Owner Password Credentials: o cliente se autentica com
 * HTTP Basic (client-id / client-secret) e o usuário com login/senha.
 * O token emitido é validado pelo Resource Server (SecurityConfig).
 */
@RestController
public class AuthController {

	@Value("${security.client-id}")
	private String clientId;

	@Value("${security.client-secret}")
	private String clientSecret;

	@Autowired
	private AuthenticationManager authenticationManager;

	@Autowired
	private JwtEncoder jwtEncoder;

	@PostMapping(value = "/oauth2/token")
	public ResponseEntity<Map<String, Object>> token(
			@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
			@RequestParam(value = "grant_type", required = false) String grantType,
			@RequestParam(value = "client_id", required = false) String clientIdParam,
			@RequestParam(value = "username", required = false) String username,
			@RequestParam(value = "password", required = false) String password) {

		// 1) Confere o cliente (HTTP Basic com client-id / client-secret)
		if (!isValidClient(authorization, clientIdParam)) {
			return error(HttpStatus.UNAUTHORIZED, "invalid_client", "Cliente inválido");
		}

		// 2) Só o fluxo password é suportado aqui
		if (!"password".equals(grantType)) {
			return error(HttpStatus.BAD_REQUEST, "unsupported_grant_type", "Grant type não suportado");
		}

		// 3) Autentica o usuário (e-mail / senha, BCrypt)
		Authentication authentication;
		try {
			authentication = authenticationManager.authenticate(
					new UsernamePasswordAuthenticationToken(username, password));
		} catch (Exception e) {
			return error(HttpStatus.BAD_REQUEST, "invalid_grant", "Usuário ou senha inválidos");
		}

		// 4) Emite o JWT com as roles do usuário
		List<String> authorities = authentication.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.toList();

		Instant now = Instant.now();
		long expiresIn = 86400L;

		JwtClaimsSet claims = JwtClaimsSet.builder()
				.issuer("bds04")
				.issuedAt(now)
				.expiresAt(now.plusSeconds(expiresIn))
				.subject(authentication.getName())
				.claim("authorities", authorities)
				.build();

		String tokenValue = jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();

		Map<String, Object> body = new HashMap<>();
		body.put("access_token", tokenValue);
		body.put("token_type", "Bearer");
		body.put("expires_in", expiresIn);
		body.put("scope", String.join(" ", authorities));

		HttpHeaders headers = new HttpHeaders();
		headers.set(HttpHeaders.CONTENT_TYPE, "application/json;charset=UTF-8");
		return new ResponseEntity<>(body, headers, HttpStatus.OK);
	}

	private boolean isValidClient(String authorization, String clientIdParam) {
		if (authorization == null || !authorization.startsWith("Basic ")) {
			return false;
		}
		try {
			String decoded = new String(
					Base64.getDecoder().decode(authorization.substring("Basic ".length())),
					StandardCharsets.UTF_8);
			int colon = decoded.indexOf(':');
			if (colon < 0) {
				return false;
			}
			String id = decoded.substring(0, colon);
			String secret = decoded.substring(colon + 1);
			boolean basicOk = clientId.equals(id) && clientSecret.equals(secret);
			boolean paramOk = clientIdParam == null || clientId.equals(clientIdParam);
			return basicOk && paramOk;
		} catch (IllegalArgumentException e) {
			return false;
		}
	}

	private ResponseEntity<Map<String, Object>> error(HttpStatus status, String error, String description) {
		Map<String, Object> body = new HashMap<>();
		body.put("error", error);
		body.put("error_description", description);
		HttpHeaders headers = new HttpHeaders();
		headers.set(HttpHeaders.CONTENT_TYPE, "application/json;charset=UTF-8");
		return new ResponseEntity<>(body, headers, status);
	}
}
