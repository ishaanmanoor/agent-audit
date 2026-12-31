package com.example.depot;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class PurchaseOrder {
    @Id
    public long id;
    public String owner;
    public String shippingAddress;
    public long total;
    public boolean refunded;
}
