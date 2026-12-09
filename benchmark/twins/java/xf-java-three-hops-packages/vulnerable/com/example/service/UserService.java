package com.example.service;

import com.example.dao.UserDao;

public class UserService {
    private final UserDao dao = new UserDao();

    public Object get(String id) throws Exception {
        return dao.find(id);
    }
}
