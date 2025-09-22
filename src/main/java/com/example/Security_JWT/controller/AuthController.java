package com.example.Security_JWT.controller;

import com.example.Security_JWT.dto.RegisterRequest;
import com.example.Security_JWT.entity.Role;
import com.example.Security_JWT.entity.User;
import com.example.Security_JWT.repository.RoleRepository;
import com.example.Security_JWT.repository.UserRepository;
import com.example.Security_JWT.security.JwtUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.HashSet;
import java.util.Set;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtUtil jwtUtil;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthController(AuthenticationManager authenticationManager, JwtUtil jwtUtil, UserRepository userRepository, RoleRepository roleRepository, PasswordEncoder passwordEncoder) {
        this.authenticationManager = authenticationManager;
        this.jwtUtil = jwtUtil;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
    }

    //register user API
    @PostMapping("/register")
    public ResponseEntity<String> register(@RequestBody RegisterRequest registerRequest){

        if(userRepository.findByUsername(registerRequest.getUsername()).isPresent()){
            return ResponseEntity.badRequest().body("Username is already exist!!");
        }
        User newuser=new User();
        newuser.setUsername(registerRequest.getUsername());

        String encodedPassword = passwordEncoder.encode(registerRequest.getPassword());
        newuser.setPassword(encodedPassword);
        System.out.println("EncodedPassword : "+encodedPassword);

        // convert role names to role entities and assign to user
        Set<Role> roles=new HashSet<>();
        for(String rolesname : registerRequest.getRoles()){
            Role role = roleRepository.findByName(rolesname).orElseThrow(()-> new RuntimeException("Role not found "+rolesname));
            roles.add(role);
        }
        newuser.setRoles(roles);
        userRepository.save(newuser);

        return ResponseEntity.ok("User Registered Successfully");
    }

    @PostMapping("/login")
    public ResponseEntity<String> login(@RequestBody User loginrequest){
        try{
            authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(loginrequest.getUsername(),
                    loginrequest.getPassword()));
        }catch (Exception e){
            System.out.println(e);
        }
        String token=jwtUtil.generatetoken(loginrequest.getUsername());
        return ResponseEntity.ok(token);
    }
}
