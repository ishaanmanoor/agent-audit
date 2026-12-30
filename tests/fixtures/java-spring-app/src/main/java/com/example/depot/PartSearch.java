package com.example.depot;

import jakarta.persistence.EntityManager;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class PartSearch {

    private static final Map<String, String> SORTS = Map.of("name", "p.name", "price", "p.price");

    private final EntityManager em;

    PartSearch(EntityManager em) {
        this.em = em;
    }

    List<Part> byName(String name) {
        String jpql = "select p from Part p where p.name like '%" + name + "%'";
        return em.createQuery(jpql, Part.class).getResultList();
    }

    List<Part> inCategory(String category, String sort) {
        String column = SORTS.getOrDefault(sort, "p.name");
        return em.createQuery("select p from Part p where p.category = :category order by " + column, Part.class)
            .setParameter("category", category)
            .getResultList();
    }

    @Transactional
    void setCount(long partId, int count) {
        em.createQuery("update Part p set p.count = :count where p.id = :id")
            .setParameter("count", count)
            .setParameter("id", partId)
            .executeUpdate();
    }
}
