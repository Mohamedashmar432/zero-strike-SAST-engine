package com.example.web;

import com.example.service.AccountService;
import jakarta.validation.Valid;
import org.springframework.stereotype.Controller;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

@Controller
public class SignupController {
    private final AccountService accounts;

    public SignupController(AccountService accounts) {
        this.accounts = accounts;
    }

    @PostMapping("/signup")
    public String signup(@ModelAttribute("form") @Valid SignupForm form, BindingResult errors) {
        if (errors.hasErrors()) {
            return "signup";
        }
        accounts.create(form.getUsername());
        return "redirect:/home";
    }
}
