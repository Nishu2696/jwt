package com.example.jwt.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Component
public class JWTTokenGenerationService {

    @Value("${spring.token.secret}")
    private String secret;

    public String generateToken(String username) {
        Map<String, Object> claims = new HashMap<String, Object>();
        return createToken(claims, username);
    }

    public String createToken(Map<String, Object> claims, String username) {
        return Jwts
                .builder()
                .setSubject(username)
                .setClaims(claims)
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis()+ 1000*60))
                .signWith(getSecretKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public SecretKey getSecretKey() {
        byte[] encodedKey = Decoders.BASE64.decode(secret);
        return Keys.hmacShaKeyFor(encodedKey);
    }

    public Boolean ValidateToken(String token, UserDetails userDetails) {
        final  String username = extractUserName(token);
        return (username.equals(userDetails.getUsername()) && !isTokenExpired(token));
    }

    public String extractUserName(String token) {
//        return extractClaims(token, Claims -> Claims.getSubject());
        return extractClaims(token, Claims::getSubject);
    }

//    private String extractClaims(String token, Function<Claims, String> extractor) {} -> this is for getting username from the token using claims
//    private Date extractClaims(String token, Function<Claims, Date> extractor) {} -> this is for getting expiry Date from the token using claims
//    <T> refers to a generic function is being created
//    the next T this can be of any return type, say String, Integer, Date, Object this depends on what return type function call expects
//    Function<Claims, T> consider it in this way, Function<input data type, Output return type>

    public <T> T extractClaims(String token, Function<Claims, T> extractor) {
        final Claims claims  = extractAllClaims(token);
        return extractor.apply(claims);
    }

    public Claims extractAllClaims(String token) {
        return Jwts
                .parserBuilder()
                .setSigningKey(getSecretKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public boolean isTokenExpired(String token) {
        return extractToken(token).before(new Date());
    }

    public Date extractToken(String token) {
        return extractClaims(token, Claims::getExpiration);
    }
}
