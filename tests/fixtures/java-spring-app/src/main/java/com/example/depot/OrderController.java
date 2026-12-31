package com.example.depot;

import java.security.Principal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/orders")
public class OrderController {

    private final OrderRepository orders;

    OrderController(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/{id}")
    PurchaseOrder show(@PathVariable long id) {
        return orders.findById(id).orElseThrow();
    }

    @DeleteMapping("/{id}")
    void cancel(@PathVariable long id, Principal principal) {
        PurchaseOrder order = orders.findByIdAndOwner(id, principal.getName()).orElseThrow();
        orders.delete(order);
    }
}
