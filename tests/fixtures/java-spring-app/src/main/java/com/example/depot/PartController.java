package com.example.depot;

import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PartController {

    private final PartSearch parts;

    PartController(PartSearch parts) {
        this.parts = parts;
    }

    @GetMapping("/parts")
    List<Part> search(@RequestParam String name) {
        return parts.byName(name);
    }

    @GetMapping("/parts/category")
    List<Part> category(@RequestParam String category, @RequestParam(defaultValue = "name") String sort) {
        return parts.inCategory(category, sort);
    }
}
