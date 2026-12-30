package com.example.depot;

import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/staff")
public class StaffController {

    private final OrderRepository orders;

    StaffController(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/refunds")
    @PreAuthorize("hasRole('STAFF')")
    List<PurchaseOrder> refunds() {
        return orders.findByRefunded(true);
    }

    @PostMapping("/refunds/{id}")
    void refund(@PathVariable long id) {
        PurchaseOrder order = orders.findById(id).orElseThrow();
        order.refunded = true;
        orders.save(order);
    }
}
