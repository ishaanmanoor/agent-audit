package com.example.depot;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class Part {
    @Id
    public long id;
    public String name;
    public String category;
    public long price;
    public int count;
}
