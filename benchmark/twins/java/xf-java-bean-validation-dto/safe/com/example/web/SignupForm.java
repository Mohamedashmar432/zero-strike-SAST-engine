package com.example.web;

import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class SignupForm {
    @Size(min = 3, max = 20)
    @Pattern(regexp = "[a-z0-9-]*", message = "lowercase letters, digits and dashes only")
    private String username;

    @Size(min = 6, max = 10)
    private String password;
}
