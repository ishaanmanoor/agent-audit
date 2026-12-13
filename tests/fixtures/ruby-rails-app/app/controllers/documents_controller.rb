class DocumentsController < AuthenticatedController
  def show
    send_file(Rails.root.join("storage", params[:name]))
  end

  def download
    document = Current.account.documents.find_by!(download_name: params[:name])
    send_file(document.storage_path)
  end
end
