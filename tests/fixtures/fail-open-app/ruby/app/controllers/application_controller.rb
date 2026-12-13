class ApplicationController < ActionController::Base
  before_action :authenticate_user!

  private

  def authenticate_user!
    return unless ENV["AUTH_ENABLED"]

    head :unauthorized unless current_user
  end
end
