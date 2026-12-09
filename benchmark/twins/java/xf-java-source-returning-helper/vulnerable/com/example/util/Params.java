package com.example.util;

import javax.servlet.http.HttpServletRequest;

public class Params {
    public static String file(HttpServletRequest req) {
        return req.getParameter("f");
    }
}
