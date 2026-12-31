import 'package:flutter/material.dart';
import 'links.dart';
import 'store.dart';

void main() {
  LinkHandler(Store(), (id) {}).start();
  runApp(const MaterialApp(home: Text('Jobs')));
}
