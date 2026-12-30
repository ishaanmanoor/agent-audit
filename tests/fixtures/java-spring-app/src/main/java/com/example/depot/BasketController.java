package com.example.depot;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BasketController {

    private final ObjectMapper mapper = new ObjectMapper();

    BasketController() {
        mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
    }

    @PostMapping("/basket/restore")
    Object restore(@RequestBody String saved) throws Exception {
        return mapper.readValue(saved, Object.class);
    }
}
