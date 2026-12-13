class ApplicationController < ActionController::Base
  before_action :authenticate_user!

  private

  def authenticate_user!
    redirect_to "/sign-in" unless current_user
  end

  def current_user
    @current_user ||= User.find_by(id: session[:user_id])
  end

  def set_current_account
    Current.account = current_user.account
  end
end
