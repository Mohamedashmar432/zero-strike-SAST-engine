package com.example.web;

import com.example.dao.UserRepo;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    private final UserRepo svc;

    public UserController(UserRepo svc) {
        this.svc = svc;
    }

    @GetMapping("/u")
    public Object get(@RequestParam String id) throws Exception {
        return svc.get("1");
    }
}
