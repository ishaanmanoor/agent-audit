class DocumentsController < AuthenticatedController
  def show
    # Vulnerable: the client controls a path beneath the private storage directory.
    send_file(Rails.root.join("storage", params[:name]))
  end

  def safe_show
    # Safe twin: a stored document is selected through the caller's authorized account.
    document = Current.account.documents.find_by!(download_name: params[:name])
    send_file(document.storage_path)
  end
end
