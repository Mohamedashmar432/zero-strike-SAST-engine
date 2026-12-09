package com.example.service;

import com.example.dao.UserDao;
import org.springframework.stereotype.Service;

@Service
public class UserService {
    private final UserDao dao;

    public UserService(UserDao dao) {
        this.dao = dao;
    }

    public Object get(String id) throws Exception {
        return dao.find(id);
    }
}
