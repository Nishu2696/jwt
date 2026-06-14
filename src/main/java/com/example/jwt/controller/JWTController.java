package com.example.jwt.controller;

import com.example.jwt.entity.JWTEntity;
import com.example.jwt.service.JWTService;
import com.example.jwt.service.JWTTokenGenerationService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class JWTController {

    @Autowired
    private JWTService jwtService;

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JWTTokenGenerationService jwtTokenGenerationService;

    @PostMapping("/register")
    public JWTEntity registerUser(@RequestBody JWTEntity jwtEntity) throws Exception {
        System.out.println("Registering User: " + jwtEntity.getUsername());
        System.out.println("Phone Number: " + jwtEntity.getPhoneNumber());
        return jwtService.registerUser(jwtEntity);
    }

    @PostMapping("/login")
    public ResponseEntity<String> loginUser(@RequestBody JWTEntity jwtEntity) {
        UsernamePasswordAuthenticationToken  token = new UsernamePasswordAuthenticationToken(jwtEntity.getUsername(), jwtEntity.getPassword());

        Authentication authenticate = authenticationManager.authenticate(token);

        if (authenticate.isAuthenticated()) {
            String jwtToken = jwtTokenGenerationService.generateToken(jwtEntity.getUsername());
            return new ResponseEntity<>(jwtToken, HttpStatus.OK);
        } else {
            return new ResponseEntity<>("Unsuccessful", HttpStatus.UNAUTHORIZED);
        }
    }

    @GetMapping("/user")
    public String getUser() {
        return "user";
    }
}
