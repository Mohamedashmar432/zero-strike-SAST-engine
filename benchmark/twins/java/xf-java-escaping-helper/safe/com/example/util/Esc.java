package com.example.util;

import org.apache.commons.text.StringEscapeUtils;

public class Esc {
    public static String clean(String s) {
        return StringEscapeUtils.escapeHtml4(s);
    }
}
