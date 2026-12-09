package com.example.facade;

import com.example.service.UserService;

public class UserFacade {
    private final UserService svc = new UserService();

    public Object lookup(String id) throws Exception {
        return svc.get(id);
    }
}
