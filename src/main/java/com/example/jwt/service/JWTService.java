package com.example.jwt.service;

import com.example.jwt.entity.JWTEntity;
import com.example.jwt.repository.JWTRepository;
import lombok.AllArgsConstructor;
import lombok.NoArgsConstructor;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.bind.annotation.RequestBody;

import java.util.Collections;

@Service
@RequiredArgsConstructor
public class JWTService implements UserDetailsService {
    private final JWTRepository jwtRepository;
    private final BCryptPasswordEncoder bCryptPasswordEncoder;

    public JWTEntity registerUser(@RequestBody JWTEntity jwtEntity) throws Exception {
        String encodedPassword = bCryptPasswordEncoder.encode(jwtEntity.getPassword());
        jwtEntity.setPassword(encodedPassword);

        System.out.println("Registering User: " + jwtEntity.getUsername());

        JWTEntity savedUser = jwtRepository.save(jwtEntity);

        if (savedUser.getId() == null) {
            throw new Exception("Try sometime later");
        }

        return savedUser;
    }

    @Override
    public UserDetails loadUserByUsername(String userName) throws UsernameNotFoundException {
        JWTEntity userDetails = jwtRepository.findByUsername(userName);

        if (userDetails == null) {
            throw new UsernameNotFoundException(userName);
        }
        return new User(userDetails.getUsername(), userDetails.getPassword(), Collections.emptyList());
    }
}
