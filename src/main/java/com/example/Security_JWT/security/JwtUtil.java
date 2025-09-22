package com.example.Security_JWT.security;


import com.example.Security_JWT.entity.Role;
import com.example.Security_JWT.entity.User;
import com.example.Security_JWT.repository.UserRepository;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@Component
public class JwtUtil {


    // to generate the secret key
    private static final SecretKey secretkey = Keys.secretKeyFor(SignatureAlgorithm.HS512);

    // to set the expiration time
    private final int jwtExpirationMs = 86400000;

    @Autowired
    private UserRepository userRepository;

    // generate the token
    public String generatetoken(String username){
        Optional<User> user=userRepository.findByUsername(username);
        Set<Role> roles =user.get().getRoles();

        // add roles to token

        return Jwts.builder().setSubject(username).claim("roles",roles.stream()
                .map(role->role.getName()).collect(Collectors.joining(",")))
                .setIssuedAt(new Date())
                .setExpiration(new Date(new Date().getTime()+jwtExpirationMs))
                .signWith(secretkey).compact();
    }

    // extract username
    public String extractUsername(String token){
        return Jwts.parserBuilder().setSigningKey(secretkey).build().parseClaimsJws(token).getBody().getSubject();
    }

    // extract roles
    public Set<String> extractRoles(String token){
        String rolesString = Jwts.parserBuilder().setSigningKey(secretkey)
                .build().parseClaimsJws(token).getBody().get("roles",String.class);
        return Set.of(rolesString);
    }

    // token validation

    public boolean isTokenValid(String token){
        try{
            Jwts.parserBuilder().setSigningKey(secretkey).build().parseClaimsJws(token);
            return true;
        }catch (JwtException | IllegalArgumentException e){
            return false;
        }
    }
}
