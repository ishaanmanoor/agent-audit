package com.example.depot;

import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/internal/stock")
public class StockController {

    private final PartSearch parts;

    StockController(PartSearch parts) {
        this.parts = parts;
    }

    @PutMapping("/{partId}")
    void setCount(@PathVariable long partId, @RequestParam int count) {
        parts.setCount(partId, count);
    }
}
