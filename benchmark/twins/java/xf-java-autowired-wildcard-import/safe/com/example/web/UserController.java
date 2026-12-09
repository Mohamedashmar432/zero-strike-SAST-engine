package com.example.web;

import com.example.dao.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    @Autowired
    private UserDao dao;

    @GetMapping("/u")
    public Object get(@RequestParam String id) throws Exception {
        return dao.find("1");
    }
}
