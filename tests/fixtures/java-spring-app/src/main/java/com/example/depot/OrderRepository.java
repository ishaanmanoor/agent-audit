package com.example.depot;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OrderRepository extends JpaRepository<PurchaseOrder, Long> {
    Optional<PurchaseOrder> findByIdAndOwner(long id, String owner);

    List<PurchaseOrder> findByRefunded(boolean refunded);
}
