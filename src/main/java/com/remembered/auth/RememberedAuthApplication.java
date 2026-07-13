package com.remembered.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class RememberedAuthApplication {

    public static void main(String[] args) {
        SpringApplication.run(RememberedAuthApplication.class, args);
    }
}
