package com.example.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class AccountService {
    private final JdbcTemplate jdbcTemplate;

    public AccountService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void create(String username) {
        jdbcTemplate.execute("CREATE SCHEMA \"" + username + "\" authorization dba"); // zs-expect: CWE-89 ZS-JAVA-059
    }
}
