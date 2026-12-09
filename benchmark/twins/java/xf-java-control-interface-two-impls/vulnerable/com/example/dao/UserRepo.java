package com.example.dao;

import java.sql.ResultSet;

public interface UserRepo {
    ResultSet find(String id) throws Exception;
}
