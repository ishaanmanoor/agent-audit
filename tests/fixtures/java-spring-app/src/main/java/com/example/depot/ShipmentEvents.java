package com.example.depot;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import org.springframework.stereotype.Component;

@Component
public class ShipmentEvents {

    interface Event {}

    record Packed(long orderId) implements Event {}

    record Shipped(long orderId, String carrier) implements Event {}

    private final ObjectMapper mapper = new ObjectMapper();

    ShipmentEvents() {
        mapper.activateDefaultTyping(
            BasicPolymorphicTypeValidator.builder().allowIfBaseType(Event.class).build(),
            ObjectMapper.DefaultTyping.NON_CONCRETE_AND_ARRAYS);
    }

    Event read(String json) throws Exception {
        return mapper.readValue(json, Event.class);
    }
}
