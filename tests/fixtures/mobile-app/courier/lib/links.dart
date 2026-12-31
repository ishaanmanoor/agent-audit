import 'package:app_links/app_links.dart';
import 'store.dart';

class LinkHandler {
  LinkHandler(this.store, this.openJob);

  final Store store;
  final void Function(String id) openJob;

  void start() {
    AppLinks().uriLinkStream.listen((uri) async {
      if (uri.host == 'signin') {
        await store.saveAccess(uri.queryParameters['token'] ?? '');
      }
      if (uri.host == 'job') {
        openJob(uri.queryParameters['id'] ?? '');
      }
    });
  }
}
